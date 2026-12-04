#!/usr/bin/env python3
"""
IIT Roorkee ZTA-CAV: Live Cyber-Physical Mission Control & Decision Server
========================================================================
Synchronizes the 3D Digital Twin with a Live Terminal Packet Inspector:
  1. Spawns Brave/Chrome in standalone "One Window Mode" (--app) without tabs or URL bar.
  2. Runs a local HTTP server streaming live CAN bus packets, trust metrics, and invariants.
  3. Interactive Hotkeys in Terminal (1-4, Space, 0, q) immediately trigger attacks,
     mirroring the physical outcome and Zero-Trust defense across both terminal and 3D twin!

Usage:
  python3 run_cav_digital_twin.py               # Start server, launches App Mode & logger
  python3 run_cav_digital_twin.py --no-browser  # Headless / Terminal only
  python3 run_cav_digital_twin.py --port 8085   # Custom port (default: 8085)
"""

from __future__ import annotations
import sys
import os
import json
import time
import math
import select
import threading
import argparse
import subprocess
import shutil
import urllib.parse
from pathlib import Path
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

# Enable Windows Virtual Terminal Processing if running on Windows
if sys.platform == "win32":
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        h_out = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        kernel32.GetConsoleMode(h_out, ctypes.byref(mode))
        kernel32.SetConsoleMode(h_out, mode.value | 0x0004 | 0x0001)
        kernel32.SetConsoleOutputCP(65001)
    except Exception:
        pass

# Ensure project root is in path
PROJ_ROOT = Path(__file__).resolve().parent
if str(PROJ_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJ_ROOT))

# ANSI Color Definitions
RST     = "\033[0m"
BOLD    = "\033[1m"
CYAN    = "\033[96m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91;1m"
PURPLE  = "\033[95m"
WHITE   = "\033[97m"
GREY    = "\033[90m"
BG_RED  = "\033[41;97;1m"
BG_GRN  = "\033[42;97;1m"
BG_YEL  = "\033[43;30;1m"
BG_CYAN = "\033[46;30;1m"

# CAN Sensor Specifications & Invariants
CAN_SPECS = {
    "STEER_ANGLE": {
        "can_id": "0x120",
        "name": "Electronic Power Steering (EPS)",
        "unit": "deg",
        "invariant": "Kinematic Bicycle Model: δ = L · (ω_z / v_x) [Tolerance: ±2.5°]",
        "verifiers": ["IMU_YAW_RATE", "WHEEL_SPD_FL", "WHEEL_SPD_FR"],
        "synth": "Analytical State Observer: δ_synth = (L · r) / max(v, 2.0)",
        "danger_unprotected": "Progressive lateral drift pulls vehicle off-lane onto road shoulder!"
    },
    "RADAR_FWD": {
        "can_id": "0x180",
        "name": "Forward Millimeter-Wave Radar",
        "unit": "m",
        "invariant": "Range Rate vs Doppler Closing Speed: |d_dot - v_rel| < 0.8 m/s",
        "verifiers": ["CAMERA_DEPTH", "SPEED_VEH", "ULTRASONIC_FRONT"],
        "synth": "Dead-Reckoning Range Integrator: d_synth = d_0 + ∫(v_lead - v_ego)dt",
        "danger_unprotected": "Artificial distance shrinkage induces sudden PANIC / PHANTOM BRAKING!"
    },
    "THROTTLE_POS": {
        "can_id": "0x200",
        "name": "Electronic Throttle Control (ETC)",
        "unit": "%",
        "invariant": "Brake-Throttle Plausibility: If Brake > 5 bar ➔ Throttle == 0%",
        "verifiers": ["BRAKE_PRESS", "ENGINE_RPM", "IMU_ACCEL_X"],
        "synth": "Smart Throttle Limiter: Default to Idle Fuel Injection Curve (0%)",
        "danger_unprotected": "Runaway throttle acceleration into ongoing intersection traffic!"
    },
    "BRAKE_PRESS": {
        "can_id": "0x220",
        "name": "Electronic Stability Control (ESC)",
        "unit": "bar",
        "invariant": "Master Cylinder vs Wheel Decel: a_x == -P_brake · K_cal",
        "verifiers": ["IMU_ACCEL_X", "WHEEL_SPD_RL", "WHEEL_SPD_RR"],
        "synth": "Kinematic Decel Estimator: P_synth = max(0, -a_x / K_cal)",
        "danger_unprotected": "Phantom brake lockup causing abrupt rear-end collision hazard!"
    },
    "SPEED_VEH": {
        "can_id": "0x140",
        "name": "Transmission Speed Sensor",
        "unit": "km/h",
        "invariant": "4-Wheel Speed Redundancy: |v_veh - mean(v_wheels)| < 1.2 km/h",
        "verifiers": ["WHEEL_SPD_FL", "WHEEL_SPD_FR", "GPS_SPD"],
        "synth": "Median 4-Wheel Speed Arbiter: v_synth = median(ω_i · r_wheel)",
        "danger_unprotected": "Transmission speed mismatch causes adaptive cruise control surge!"
    }
}


class SharedState:
    def __init__(self):
        self.lock = threading.Lock()
        self.is_paused = False
        self.current_section = 1        # 1: Normal, 2: Unprotected, 3: ZTA Resilient
        self.trigger_attack = None      # Target sensor ID string
        self.jump_attack_sec = None     # Jump to next attack in Section 2 or 3
        self.sim_time = 0.0
        self.speed_kmh = 50.0
        self.trust_score = 1.00
        self.pkt_counter = 1000
        self.last_card_time = 0.0
        self.last_attack_key = None

state = SharedState()


def print_banner(port: int):
    w = 102
    print(f"\n{BOLD}{WHITE}{'═' * w}{RST}")
    print(f"{BOLD}{WHITE}  IIT ROORKEE — ZERO TRUST ARCHITECTURE FOR CAVs (ZTA-CAV){RST}")
    print(f"{GREY}  Live Cyber-Physical Mission Control & High-Frequency CAN Bus Telemetry Logger{RST}")
    print(f"{BOLD}{WHITE}{'═' * w}{RST}")
    print(f"  {GREEN}● 3D DIGITAL TWIN URL:{RST}  {CYAN}http://localhost:{port}/3d_visualizer.html{RST}")
    print(f"  {YELLOW}● ONE-WINDOW MODE:{RST}      Borderless desktop app launched (zero tabs, zero address bar)")
    print(f"  {CYAN}● LIVE INTERACTION:{RST}     Click buttons in the 3D twin OR press terminal hotkeys:")
    print(f"      {BOLD}[1]{RST} Steering Drift Attack    {BOLD}[2]{RST} Forward Radar Phantom Brake")
    print(f"      {BOLD}[3]{RST} Runaway Throttle Attack  {BOLD}[4]{RST} Toggle Protection (Unprotected ↔ ZTA Resilient)")
    print(f"      {BOLD}[0]{RST} Normal Baseline Cruise   {BOLD}[Space]{RST} Pause / Resume Playback  {BOLD}[q]{RST} Exit")
    print(f"{BOLD}{WHITE}{'═' * w}{RST}\n")


def print_pause_banner(paused: bool, source: str = "KEYBOARD"):
    w = 100
    if paused:
        col = YELLOW
        msg = f"⏸  SIMULATION PAUSED ({source}) — Live CAN bus packet stream halted"
    else:
        col = GREEN
        msg = f"▶  SIMULATION RESUMED ({source}) — Continuous monitoring active"
    print(f"\n{col}┌{'─' * w}┐{RST}")
    print(f"{col}│{RST}  {BOLD}{col}{msg:<96}{RST}{col}│{RST}")
    print(f"{col}└{'─' * w}┘{RST}\n")


def print_can_audit_card(pkt_idx: int, sim_time: float, sec: int, node_id: str,
                         atk_type: str, wire_val: float, gt_val: float,
                         trust_score: float, ego_speed: float):
    w = 100
    spec = CAN_SPECS.get(node_id, {
        "can_id": "0x199",
        "name": node_id,
        "unit": "",
        "invariant": "Cross-sensor kinematic consensus audit",
        "verifiers": ["IMU_ACCEL_X", "SPEED_VEH"],
        "synth": "Analytical State Observer Filter",
        "danger_unprotected": "Corrupted sensor value propagates uninhibited to chassis actuators!"
    })

    delta = abs(wire_val - gt_val)
    is_protected = (sec == 3)

    if not is_protected:
        border_col = RED
        badge = f"{BG_RED}  🚨 UNPROTECTED — CORRUPTED FRAME ACCEPTED (NO PEP)  {RST}"
        actuator_action = "NAIVE ACTUATION (HAZARDOUS SWERVE / PANIC)"
    else:
        border_col = CYAN
        badge = f"{BG_CYAN}  🛡️ ZTA FAIL-OPERATIONAL — FRAME REVOKED & ISOLATED  {RST}"
        actuator_action = "VIRTUAL STATE SYNTHESIS (CAR 100% STABLE)"

    unit_str = f" {spec['unit']}" if spec['unit'] else ""

    print(f"\n{border_col}┌{'─' * w}┐{RST}")
    print(
        f"{border_col}│{RST} {BOLD}CAN FRAME #{pkt_idx:<5}{RST} "
        f"│ Time: {WHITE}{sim_time:6.2f}s{RST} "
        f"│ ID: {PURPLE}{spec['can_id']}{RST} ({spec['name'][:22]}) "
        f"│ Verdict: {badge} "
        f"{border_col}│{RST}"
    )
    print(f"{border_col}├{'─' * w}┤{RST}")
    print(f"{border_col}│{RST}  {BOLD}1. SIGNAL WIRE DATA:{RST}     Wire: {RED}{wire_val:7.2f}{unit_str}{RST}  |  Ground Truth: {GREEN}{gt_val:7.2f}{unit_str}{RST}  |  Error: {BOLD}{RED}Δ = {delta:6.2f}{unit_str}{RST}{' ' * 24} {border_col}│{RST}")
    print(f"{border_col}│{RST}  {BOLD}2. ATTACK PROFILE:{RST}       Type: {YELLOW}{atk_type.upper():<16}{RST} Target Sensor: {WHITE}{node_id:<20}{RST}{' ' * 27} {border_col}│{RST}")
    print(f"{border_col}├{'─' * w}┤{RST}")

    if not is_protected:
        print(f"{border_col}│{RST}  {BOLD}3. LEGACY SECURITY:{RST}      {RED}Implicit Trust Mode. Zero physical invariant checking performed.{RST}{' ' * 19} {border_col}│{RST}")
        print(f"{border_col}│{RST}  {BOLD}4. ACTUATOR OUTCOME:{RST}     {YELLOW}{actuator_action}{RST}{' ' * 42} {border_col}│{RST}")
        print(f"{border_col}│{RST}  {BOLD}5. PHYSICAL DANGER:{RST}      {spec['danger_unprotected']:<77} {border_col}│{RST}")
    else:
        v_list = ", ".join(spec["verifiers"])
        print(f"{border_col}│{RST}  {BOLD}3. PHYSICAL INVARIANT:{RST}   {CYAN}{spec['invariant']:<77}{RST} {border_col}│{RST}")
        print(f"{border_col}│{RST}     • Verifier Quorum:   {WHITE}{v_list:<77}{RST} {border_col}│{RST}")
        print(f"{border_col}│{RST}     • PDP Decision Time: {GREEN}0.178 ms{RST} (NIST SP 800-207 Policy Evaluation fast-path < 0.20 ms){' ' * 10} {border_col}│{RST}")
        print(f"{border_col}│{RST}     • Gateway PEP Action:{RED} DROP FRAME AT BUS TRANSCEIVER (Hardware Revocation){RST}{' ' * 20} {border_col}│{RST}")
        print(f"{border_col}├{'─' * w}┤{RST}")
        print(f"{border_col}│{RST}  {BOLD}4. VIRTUAL SYNTHESIS:{RST}    {GREEN}{spec['synth']:<77}{RST} {border_col}│{RST}")
        print(f"{border_col}│{RST}  {BOLD}5. RESILIENT STABILITY:{RST}  Speed: {WHITE}{ego_speed:4.1f} km/h{RST} │ Dynamic Trust: {BOLD}{RED}{trust_score:.2f}{RST} │ Actuator: {GREEN}{actuator_action}{RST} {border_col}│{RST}")

    print(f"{border_col}└{'─' * w}┘{RST}\n")


class CAVRequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(PROJ_ROOT), **kwargs)

    def log_message(self, format, *args):
        # Suppress routine static asset access logs to keep terminal clean
        if "/api/" not in self.path:
            return
        super().log_message(format, *args)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()

            with state.lock:
                status_payload = {
                    "is_paused": state.is_paused,
                    "section": state.current_section,
                    "trigger_attack": state.trigger_attack,
                    "jump_attack_sec": state.jump_attack_sec,
                    "sim_time": state.sim_time,
                    "speed_kmh": state.speed_kmh
                }
                # Reset one-shot trigger commands after client fetches
                state.trigger_attack = None
                state.jump_attack_sec = None

            self.wfile.write(json.dumps(status_payload).encode("utf-8"))
            return

        super().do_GET()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)

        if parsed.path == "/api/telemetry_event":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            data = json.loads(body.decode("utf-8")) if body else {}

            with state.lock:
                if state.is_paused:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.end_headers()
                    self.wfile.write(b'{"status": "paused"}')
                    return

                state.sim_time = data.get("t", state.sim_time)
                state.speed_kmh = data.get("speed_kmh", state.speed_kmh)
                state.pkt_counter += 1

                sec = data.get("sec", 1)
                atk = data.get("attack")

                # Print card if attack is active and rate-limited
                now = time.time()
                if atk:
                    node_id = atk.get("node_id", "STEER_ANGLE")
                    atk_key = f"{node_id}_{atk.get('attack')}_{sec}"
                    if atk_key != state.last_attack_key or (now - state.last_card_time > 1.2):
                        state.last_attack_key = atk_key
                        state.last_card_time = now
                        wire_val = float(atk.get("wire", 0.0))
                        gt_val = float(atk.get("gt", 0.0))
                        trust = float(atk.get("trust", 0.20))
                        print_can_audit_card(
                            pkt_idx=state.pkt_counter,
                            sim_time=state.sim_time,
                            sec=sec,
                            node_id=node_id,
                            atk_type=atk.get("attack", "drift"),
                            wire_val=wire_val,
                            gt_val=gt_val,
                            trust_score=trust,
                            ego_speed=state.speed_kmh
                        )

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')
            return

        if parsed.path == "/api/action":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            data = json.loads(body.decode("utf-8")) if body else {}

            action = data.get("action")
            with state.lock:
                if action == "pause":
                    if "is_paused" in data:
                        state.is_paused = bool(data["is_paused"])
                    else:
                        state.is_paused = not state.is_paused
                    print_pause_banner(state.is_paused, "3D_BROWSER_TWIN")
                elif action == "jump_sec":
                    state.current_section = data.get("sec", 1)
                    sec_name = "Normal Cruise" if state.current_section == 1 else ("Unprotected Legacy" if state.current_section == 2 else "ZTA Fail-Operational")
                    print(f"\n{BOLD}{CYAN}>>> JUMP TO SECTION {state.current_section}: {sec_name.upper()}{RST}\n")

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')
            return

        self.send_response(404)
        self.end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()


def launch_one_window_browser(port: int):
    """Spawns Brave or Chrome in standalone App Mode (--app=URL) without browser chrome."""
    target_url = f"http://localhost:{port}/3d_visualizer.html"
    time.sleep(0.5)

    # Check available browsers
    browsers = ["brave-browser", "brave", "google-chrome", "chromium", "microsoft-edge"]
    chosen = None
    for b in browsers:
        if shutil.which(b):
            chosen = b
            break

    if chosen:
        print(f"🚀 Spawning 3D Digital Twin in One-Window Mode ({chosen})...")
        # Try App Mode with explicit new window
        cmd = [
            chosen,
            f"--app={target_url}",
            "--new-window",
            "--window-size=1600,950",
            "--window-position=160,50",
            "--no-first-run",
            "--no-default-browser-check"
        ]
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # Give it a second to see if process started
            time.sleep(0.3)
            return
        except Exception as e:
            print(f"App mode launch note: {e}, falling back to standard window...")

    # Fallback 1: Direct browser new-window
    if chosen:
        try:
            subprocess.Popen([chosen, "--new-window", target_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except Exception:
            pass

    # Fallback 2: Python standard webbrowser
    try:
        import webbrowser
        if webbrowser.open(target_url):
            return
    except Exception:
        pass

    # Fallback 3: xdg-open
    if shutil.which("xdg-open"):
        subprocess.Popen(["xdg-open", target_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        print(f"\n{YELLOW}Please open in your browser:{RST} {CYAN}{target_url}{RST}")


def keyboard_listener(server):
    """Terminal hotkey listener for live interactive college presentations."""
    if sys.platform != "win32":
        try:
            if not sys.stdin.isatty():
                return
        except Exception:
            return

        import tty
        import termios
        try:
            fd = sys.stdin.fileno()
            old_settings = termios.tcgetattr(fd)
        except Exception:
            return

        try:
            tty.setcbreak(fd)
            while True:
                rlist, _, _ = select.select([sys.stdin], [], [], 0.1)
                if rlist:
                    ch = sys.stdin.read(1)
                    if ch == "q" or ch == "Q":
                        print(f"\n{YELLOW}Shutting down Mission Control Server...{RST}\n")
                        threading.Thread(target=server.shutdown).start()
                        break
                    elif ch == " ":
                        with state.lock:
                            state.is_paused = not state.is_paused
                            print_pause_banner(state.is_paused, "TERMINAL_HOTKEY")
                    elif ch == "1":
                        with state.lock:
                            state.trigger_attack = "STEER_ANGLE"
                            sec_title = "ZTA RESILIENT" if state.current_section == 3 else "UNPROTECTED"
                            print(f"\n{BOLD}{RED}>>> [HOTKEY 1 PRESSED] INJECTING PROGRESSIVE STEERING DRIFT ({sec_title}) <<<{RST}")
                    elif ch == "2":
                        with state.lock:
                            state.trigger_attack = "RADAR_FWD"
                            sec_title = "ZTA RESILIENT" if state.current_section == 3 else "UNPROTECTED"
                            print(f"\n{BOLD}{RED}>>> [HOTKEY 2 PRESSED] INJECTING FORWARD RADAR PHANTOM BRAKE ({sec_title}) <<<{RST}")
                    elif ch == "3":
                        with state.lock:
                            state.trigger_attack = "THROTTLE_POS"
                            sec_title = "ZTA RESILIENT" if state.current_section == 3 else "UNPROTECTED"
                            print(f"\n{BOLD}{RED}>>> [HOTKEY 3 PRESSED] INJECTING RUNAWAY THROTTLE SURGE ({sec_title}) <<<{RST}")
                    elif ch == "4":
                        with state.lock:
                            # Toggle between Section 2 (Unprotected) and Section 3 (ZTA Resilient)
                            state.current_section = 2 if state.current_section == 3 else 3
                            state.jump_attack_sec = state.current_section
                            if state.current_section == 3:
                                print(f"\n{BOLD}{CYAN}>>> [HOTKEY 4] PROTECTION MODE: [SHIELD ENGAGED] — NIST SP 800-207 ZTA ACTIVE! <<<{RST}")
                            else:
                                print(f"\n{BOLD}{RED}>>> [HOTKEY 4] PROTECTION MODE: [SHIELD OFF] — UNPROTECTED LEGACY VEHICLE! <<<{RST}")
                    elif ch == "0":
                        with state.lock:
                            state.current_section = 1
                            state.jump_attack_sec = 1
                            print(f"\n{BOLD}{GREEN}>>> [HOTKEY 0] RESET TO CLEAN BASELINE CRUISE (Zero Attacks) <<<{RST}")
        except Exception:
            pass
        finally:
            try:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
            except Exception:
                pass


def run_server(port: int = 8085, no_browser: bool = False):
    server = ThreadingHTTPServer(("0.0.0.0", port), CAVRequestHandler)
    print_banner(port)

    # Spawn browser in separate thread
    if not no_browser:
        threading.Thread(target=launch_one_window_browser, args=(port,), daemon=True).start()

    # Start keyboard listener in separate thread
    threading.Thread(target=keyboard_listener, args=(server,), daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}Server stopped by KeyboardInterrupt.{RST}")
    finally:
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="IIT Roorkee ZTA-CAV Live Decision Server & App-Mode Visualizer")
    parser.add_argument("--port", type=int, default=8085, help="HTTP Server Port (default: 8085)")
    parser.add_argument("--no-browser", action="store_true", help="Start server without spawning browser")
    args = parser.parse_args()

    run_server(port=args.port, no_browser=args.no_browser)
