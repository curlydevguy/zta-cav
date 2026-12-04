"""
V2X Network Simulation Engine for IIT Roorkee Campus (ZTA-CAV Extension).

Simulates 15-20 vehicles and 3 fixed Roadside Units (RSUs) on the IIT Roorkee
campus road network. Each vehicle and RSU broadcasts 10Hz BSM-equivalent
messages (id, timestamp, x, y, speed, heading).

Supports standalone kinematics or SUMO/TraCI co-simulation, with progressive
cyber-attack injection matching sim/bus_sim.py:
  1. SYBIL attack: One rogue vehicle broadcasts multiple fake identities/positions.
  2. POSITION FALSIFICATION: GPS meaconing/offset with progressive drift.
  3. MESSAGE REPLAY: Captures past valid BSMs and rebroadcasts stale trajectories.
"""

from __future__ import annotations
import math
import random
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class V2XAttackType(str, Enum):
    NONE = "none"
    SYBIL = "sybil"                              # single rogue node spoofing multiple fake identities
    POSITION_FALSIFICATION = "position_falsif"    # progressive GPS drift / teleport offset
    MESSAGE_REPLAY = "message_replay"            # stale frame rebroadcast


@dataclass
class BSMMessage:
    """Basic Safety Message (SAE J2735 standard equivalent)."""
    msg_id: str
    station_id: str
    station_type: str        # 'VEHICLE' or 'RSU'
    timestamp: float         # simulation seconds
    pos_x: float             # local Cartesian X (meters)
    pos_y: float             # local Cartesian Y (meters)
    speed: float             # m/s
    heading: float           # radians
    accel: float             # m/s^2
    comm_range: float        # broadcast radius in meters (300m nominal)
    attack_type: str = V2XAttackType.NONE.value
    gt_pos_x: float = 0.0    # ground truth X for evaluation
    gt_pos_y: float = 0.0    # ground truth Y for evaluation
    gt_speed: float = 0.0
    gt_heading: float = 0.0
    seq: int = 0


@dataclass
class VehicleState:
    veh_id: str
    x: float
    y: float
    speed: float
    heading: float
    accel: float
    lane_id: str
    route_leg: int = 0
    route_progress: float = 0.0
    comm_range: float = 300.0
    is_attacker: bool = False
    attack_type: V2XAttackType = V2XAttackType.NONE
    attack_start: float = 0.0
    attack_end: float = 1e9
    _seq: int = 0
    _history: List[Tuple[float, float, float, float, float]] = field(default_factory=list)


@dataclass
class RSUState:
    rsu_id: str
    name: str
    x: float
    y: float
    comm_range: float = 400.0
    intersection: str = ""
    _seq: int = 0


class V2XNetworkSimulator:
    """
    Multi-vehicle and Multi-RSU V2X Simulation Engine.
    Operates at 10Hz (dt = 0.1s).
    """

    def __init__(self, num_vehicles: int = 18, seed: int = 42, sumo_bridge=None):
        self.num_vehicles = max(15, num_vehicles)
        self.seed = seed
        self.sim_time = 0.0
        self.dt = 0.1
        self.sumo_bridge = sumo_bridge
        random.seed(seed)

        # 3 Fixed RSU Towers placed at strategic IIT Roorkee intersections
        self.rsus: Dict[str, RSUState] = {
            "RSU_MAIN_GATE": RSUState("RSU_MAIN_GATE", "Main Gate Tower", -50.0, -50.0, 420.0, "Junction_SouthWest"),
            "RSU_THOMASON": RSUState("RSU_THOMASON", "Thomason Memorial Central", 0.0, 0.0, 480.0, "Roundabout_Central"),
            "RSU_CENTURY_GATE": RSUState("RSU_CENTURY_GATE", "Century Gate Tower", 50.0, 50.0, 420.0, "Junction_NorthEast"),
        }

        # Initialize Vehicle fleet
        self.vehicles: Dict[str, VehicleState] = self._init_vehicle_fleet()
        self.replay_buffer: Dict[str, List[BSMMessage]] = {}

    def _init_vehicle_fleet(self) -> Dict[str, VehicleState]:
        fleet = {}
        # Predefined circuit waypoints on the 2x2 grid / Thomason arterial loop
        lanes = ["Avenue_1_SB", "Avenue_1_NB", "Avenue_2_SB", "Avenue_2_NB", "Blvd_1_EB", "Blvd_1_WB", "Blvd_2_EB", "Blvd_2_WB"]

        for i in range(self.num_vehicles):
            vid = f"Veh_{i+1:02d}"
            # Stagger positions cleanly across the 280m x 280m urban road network
            lane = lanes[i % len(lanes)]
            offset = (i * 24.0) % 240.0 - 120.0
            spd = 11.0 + random.uniform(0.5, 5.0)

            if "Avenue_1" in lane:
                x = -50.0 + (2.1 if "SB" in lane else -2.1)
                y = offset
                heading = -math.pi / 2.0 if "SB" in lane else math.pi / 2.0
            elif "Avenue_2" in lane:
                x = 50.0 + (2.1 if "SB" in lane else -2.1)
                y = offset
                heading = -math.pi / 2.0 if "SB" in lane else math.pi / 2.0
            elif "Blvd_1" in lane:
                x = offset
                y = -50.0 + (-2.1 if "EB" in lane else 2.1)
                heading = 0.0 if "EB" in lane else math.pi
            else:
                x = offset
                y = 50.0 + (-2.1 if "EB" in lane else 2.1)
                heading = 0.0 if "EB" in lane else math.pi

            fleet[vid] = VehicleState(
                veh_id=vid,
                x=round(x, 2),
                y=round(y, 2),
                speed=round(spd, 2),
                heading=round(heading, 3),
                accel=0.0,
                lane_id=lane,
                route_progress=random.uniform(0, 100)
            )

        # Mark designated evaluation attack vehicles
        # Veh_04: Sybil attacker (broadcasts fake fleet)
        fleet["Veh_04"].is_attacker = True
        fleet["Veh_04"].attack_type = V2XAttackType.SYBIL
        fleet["Veh_04"].attack_start = 25.0
        fleet["Veh_04"].attack_end = 55.0

        # Veh_08: Position falsification (GPS spoof progressive drift)
        fleet["Veh_08"].is_attacker = True
        fleet["Veh_08"].attack_type = V2XAttackType.POSITION_FALSIFICATION
        fleet["Veh_08"].attack_start = 50.0
        fleet["Veh_08"].attack_end = 85.0

        # Veh_12: Replay attacker (stale packets)
        fleet["Veh_12"].is_attacker = True
        fleet["Veh_12"].attack_type = V2XAttackType.MESSAGE_REPLAY
        fleet["Veh_12"].attack_start = 80.0
        fleet["Veh_12"].attack_end = 110.0

        return fleet

    def step(self) -> Tuple[float, Dict[str, VehicleState], List[BSMMessage]]:
        """
        Advance simulation by 0.1s (10Hz).
        Returns: (sim_time, current_vehicle_states, list_of_broadcast_bsms)
        """
        self.sim_time = round(self.sim_time + self.dt, 4)
        t = self.sim_time

        # 1. Update vehicle kinematics (if SUMO is attached, query SUMO, else kinematics)
        if self.sumo_bridge:
            try:
                self.sumo_bridge.step()
            except Exception:
                self._update_kinematics(t)
        else:
            self._update_kinematics(t)

        # 2. Generate 10Hz BSM Broadcast Messages
        broadcast_bsms: List[BSMMessage] = []

        # A. RSUs broadcast 10Hz SPaT / CPM infrastructural beacons
        for rsu_id, rsu in self.rsus.items():
            rsu._seq += 1
            rsu_bsm = BSMMessage(
                msg_id=f"{rsu_id}_{rsu._seq}",
                station_id=rsu_id,
                station_type="RSU",
                timestamp=t,
                pos_x=rsu.x,
                pos_y=rsu.y,
                speed=0.0,
                heading=0.0,
                accel=0.0,
                comm_range=rsu.comm_range,
                attack_type=V2XAttackType.NONE.value,
                gt_pos_x=rsu.x,
                gt_pos_y=rsu.y,
                gt_speed=0.0,
                gt_heading=0.0,
                seq=rsu._seq
            )
            broadcast_bsms.append(rsu_bsm)

        # B. Vehicles broadcast 10Hz BSMs (with attack injections)
        for vid, v in self.vehicles.items():
            v._seq += 1
            gt_x, gt_y = v.x, v.y
            gt_spd, gt_hdg = v.speed, v.heading

            if vid not in self.replay_buffer:
                self.replay_buffer[vid] = []

            # Check if an attack is active on this vehicle
            atk_active = v.is_attacker and (v.attack_start <= t <= v.attack_end)
            atk_type = v.attack_type if atk_active else V2XAttackType.NONE

            out_x, out_y = gt_x, gt_y
            out_spd, out_hdg = gt_spd, gt_hdg

            if atk_active:
                dt_atk = max(0.0, t - v.attack_start)

                if atk_type == V2XAttackType.POSITION_FALSIFICATION:
                    # Progressive stealth drift matching bus_sim.py quadratic ramp formula:
                    # drift = 0.25 * dt * (1.0 + 0.04 * dt)
                    drift_dist = 0.25 * dt_atk * (1.0 + 0.040 * dt_atk)
                    out_x = gt_x + math.cos(gt_hdg + math.pi / 2.0) * drift_dist
                    out_y = gt_y + math.sin(gt_hdg + math.pi / 2.0) * drift_dist

                elif atk_type == V2XAttackType.MESSAGE_REPLAY:
                    # Replay past captured frames from 6-8 seconds ago
                    if len(self.replay_buffer[vid]) > 60:
                        stale_idx = max(0, len(self.replay_buffer[vid]) - 70)
                        stale_msg = self.replay_buffer[vid][stale_idx]
                        out_x, out_y = stale_msg.pos_x, stale_msg.pos_y
                        out_spd, out_hdg = stale_msg.speed, stale_msg.heading

            nominal_bsm = BSMMessage(
                msg_id=f"{vid}_{v._seq}",
                station_id=vid,
                station_type="VEHICLE",
                timestamp=t,
                pos_x=round(out_x, 2),
                pos_y=round(out_y, 2),
                speed=round(out_spd, 2),
                heading=round(out_hdg, 3),
                accel=round(v.accel, 2),
                comm_range=v.comm_range,
                attack_type=atk_type.value,
                gt_pos_x=round(gt_x, 2),
                gt_pos_y=round(gt_y, 2),
                gt_speed=round(gt_spd, 2),
                gt_heading=round(gt_hdg, 3),
                seq=v._seq
            )
            broadcast_bsms.append(nominal_bsm)
            self.replay_buffer[vid].append(nominal_bsm)
            if len(self.replay_buffer[vid]) > 300:
                self.replay_buffer[vid].pop(0)

            # C. Sybil Attack: Rogue vehicle simultaneously broadcasts multiple fake ghost stations
            if atk_active and atk_type == V2XAttackType.SYBIL:
                sybil_count = 3
                for s_idx in range(sybil_count):
                    ghost_id = f"GHOST_SYBIL_{s_idx+1}_{vid}"
                    g_angle = gt_hdg + (s_idx + 1) * (2.0 * math.pi / sybil_count)
                    g_dist = 6.5 + (s_idx * 3.5)
                    g_x = gt_x + math.cos(g_angle) * g_dist
                    g_y = gt_y + math.sin(g_angle) * g_dist

                    sybil_bsm = BSMMessage(
                        msg_id=f"{ghost_id}_{v._seq}",
                        station_id=ghost_id,
                        station_type="VEHICLE",
                        timestamp=t,
                        pos_x=round(g_x, 2),
                        pos_y=round(g_y, 2),
                        speed=round(gt_spd + (s_idx * 2.0), 2),
                        heading=round(gt_hdg, 3),
                        accel=0.0,
                        comm_range=v.comm_range,
                        attack_type=V2XAttackType.SYBIL.value,
                        gt_pos_x=round(gt_x, 2),
                        gt_pos_y=round(gt_y, 2),
                        gt_speed=round(gt_spd, 2),
                        gt_heading=round(gt_hdg, 3),
                        seq=v._seq
                    )
                    broadcast_bsms.append(sybil_bsm)

        return self.sim_time, self.vehicles, broadcast_bsms

    def _update_kinematics(self, t: float):
        """Continuous, closed-loop urban circulation around IIT Roorkee 2x2 grid."""
        grid_half = 135.0
        for vid, v in self.vehicles.items():
            dx = math.cos(v.heading) * v.speed * self.dt
            dy = math.sin(v.heading) * v.speed * self.dt
            v.x += dx
            v.y += dy

            # Turn logic at boundary intersections
            if v.heading == 0.0 and v.x > grid_half:
                v.x = grid_half
                v.heading = math.pi / 2.0
            elif v.heading == math.pi / 2.0 and v.y > grid_half:
                v.y = grid_half
                v.heading = math.pi
            elif v.heading == math.pi and v.x < -grid_half:
                v.x = -grid_half
                v.heading = -math.pi / 2.0
            elif v.heading == -math.pi / 2.0 and v.y < -grid_half:
                v.y = -grid_half
                v.heading = 0.0

            v.speed = max(6.0, min(22.0, v.speed + random.uniform(-0.15, 0.15)))
            v._history.append((t, v.x, v.y, v.speed, v.heading))
            if len(v._history) > 50:
                v._history.pop(0)


if __name__ == "__main__":
    sim = V2XNetworkSimulator(num_vehicles=18, seed=42)
    print(f"✅ Initialized V2X Simulator: {len(sim.vehicles)} vehicles, {len(sim.rsus)} RSUs.")
    for step_idx in range(30):
        cur_t, vehs, msgs = sim.step()
        if step_idx % 10 == 0:
            attacks = [m for m in msgs if m.attack_type != "none"]
            print(f"[t = {cur_t:5.1f}s] Broadcast {len(msgs):2d} BSMs | Active Attack Messages: {len(attacks)}")
