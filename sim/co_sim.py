"""
Co-Simulation Bridge: Couples SUMO vehicle kinematics on IIT Roorkee Campus
with the 24-Node CAN Bus Simulator for ZTA-CAV research.
"""

from __future__ import annotations
import sys
import os
import math
import random
import dataclasses
from dataclasses import dataclass, field
from typing import Optional
from pathlib import Path
from enum import Enum

# Add SUMO tools to sys.path
SUMO_TOOLS = "/usr/share/sumo/tools"
if SUMO_TOOLS not in sys.path and os.path.exists(SUMO_TOOLS):
    sys.path.append(SUMO_TOOLS)

import traci

from sim.bus_sim import AttackType, CANFrame, SensorNode, parse_attacks


@dataclass
class EgoDynamics:
    ts: float
    x: float
    y: float
    lon: float
    lat: float
    speed: float
    accel: float
    heading: float
    yaw_rate: float
    steer_angle: float
    leader_dist: float
    lat_offset: float = 0.0
    nearby_vehicles: list = field(default_factory=list)


class SUMOCANBridge:
    def __init__(self, sumo_cfg: str, ego_id: Optional[str] = None, use_gui: bool = False, seed: int = 42):
        self.sumo_cfg = sumo_cfg
        self.ego_id = ego_id
        self.use_gui = use_gui
        self.seed = seed
        self.step_dt = 0.1  # SUMO step length (10Hz)
        self.sim_time = 0.0
        random.seed(seed)

        self.last_heading = 0.0
        self.last_speed = 0.0
        self.current_dynamics = EgoDynamics(0.0, 0.0, 0.0, 77.8880, 29.8543, 0.0, 0.0, 0.0, 0.0, 0.0, 50.0, 0.0, [])

        # Build 24 nodes bound to SUMO dynamics
        self.nodes = self._build_dynamic_nodes()
        self.next_fire = {n.node_id: 0.0 for n in self.nodes}

    def start(self):
        binary = "/usr/share/sumo/bin/sumo-gui" if self.use_gui else "/usr/share/sumo/bin/sumo"
        cmd = [
            binary,
            "-c", self.sumo_cfg,
            "--step-length", str(self.step_dt),
            "--no-step-log", "true",
            "--start", "true" if self.use_gui else "false",
            "--quit-on-end", "true"
        ]
        traci.start(cmd)

    def close(self):
        try:
            traci.close()
        except Exception:
            pass

    def _build_dynamic_nodes(self) -> list[SensorNode]:
        def speed_fn(_):
            return self.current_dynamics.speed

        def accel_fn(_):
            return self.current_dynamics.accel

        def yaw_rate_fn(_):
            return self.current_dynamics.yaw_rate

        def steer_fn(_):
            return self.current_dynamics.steer_angle

        def brake_fn(_):
            return max(0.0, -self.current_dynamics.accel) * 8.0

        def throttle_fn(_):
            return max(0.0, self.current_dynamics.accel) * 9.0

        def gps_lat_fn(_):
            return self.current_dynamics.lat

        def gps_lon_fn(_):
            return self.current_dynamics.lon

        def wheel_spd_fn(bias):
            return lambda _: max(0.0, self.current_dynamics.speed * bias + random.gauss(0, 0.02))

        def rpm_fn(_):
            return 800 + self.current_dynamics.speed * 60

        def door_fn(_):
            return 0.0

        def seatbelt_fn(_):
            return 1.0

        def airbag_fn(_):
            return 0.0

        def cabin_temp_fn(t):
            return 22.0 + 2.0 * math.sin(t / 120.0)

        def engine_temp_fn(t):
            return 90.0 + 2.0 * math.sin(t / 120.0)

        def lidar_fn(_):
            return max(0.5, min(150.0, self.current_dynamics.leader_dist))

        def radar_fn(_):
            return max(0.5, min(150.0, self.current_dynamics.leader_dist - 0.5))

        def ultrasonic_fl_fn(_):
            return 1.2 + 0.1 * math.sin(self.sim_time / 5.0)

        def ultrasonic_rr_fn(_):
            return 1.5 + 0.1 * math.sin(self.sim_time / 5.0)

        def battery_fn(t):
            return 12.6 - t * 0.0002

        def tpms_fn(t):
            return 34.0 + 0.01 * math.sin(t / 60.0)

        return [
            SensorNode("SPEED_VEH", "vehicle_speed", "m/s", 20, speed_fn, 0.05, (0, 60), 8),
            SensorNode("IMU_ACCEL_X", "long_accel", "m/s^2", 50, accel_fn, 0.03, (-12, 12), 15),
            SensorNode("IMU_YAW_RATE", "yaw_rate", "deg/s", 50, yaw_rate_fn, 0.05, (-90, 90), 60),
            SensorNode("STEER_ANGLE", "steering_angle", "deg", 20, steer_fn, 0.1, (-540, 540), 200),
            SensorNode("BRAKE_PRESS", "brake_pressure", "bar", 20, brake_fn, 0.2, (0, 180), 100),
            SensorNode("THROTTLE_POS", "throttle_pct", "%", 20, throttle_fn, 0.2, (0, 100), 100),
            SensorNode("GPS_LAT", "latitude", "deg", 5, gps_lat_fn, 1e-6, (-90, 90), 0.001),
            SensorNode("GPS_LON", "longitude", "deg", 5, gps_lon_fn, 1e-6, (-180, 180), 0.001),
            SensorNode("WHEEL_SPD_FL", "wheel_speed", "m/s", 20, wheel_spd_fn(1.00), 0.03, (0, 60), 8),
            SensorNode("WHEEL_SPD_FR", "wheel_speed", "m/s", 20, wheel_spd_fn(1.00), 0.03, (0, 60), 8),
            SensorNode("WHEEL_SPD_RL", "wheel_speed", "m/s", 20, wheel_spd_fn(0.995), 0.03, (0, 60), 8),
            SensorNode("WHEEL_SPD_RR", "wheel_speed", "m/s", 20, wheel_spd_fn(0.995), 0.03, (0, 60), 8),
            SensorNode("ENGINE_RPM", "rpm", "rpm", 20, rpm_fn, 5, (0, 7000), 2000),
            SensorNode("DOOR_FL", "door_open", "bool", 2, door_fn, 0.0, (0, 1), 1),
            SensorNode("SEATBELT_DRV", "seatbelt", "bool", 2, seatbelt_fn, 0.0, (0, 1), 1),
            SensorNode("AIRBAG_STATUS", "airbag_deployed", "bool", 2, airbag_fn, 0.0, (0, 1), 1),
            SensorNode("CABIN_TEMP", "temperature", "C", 1, cabin_temp_fn, 0.1, (-10, 60), 3),
            SensorNode("ENGINE_TEMP", "temperature", "C", 1, engine_temp_fn, 0.3, (-10, 130), 5),
            SensorNode("LIDAR_FWD", "range", "m", 10, lidar_fn, 0.3, (0, 150), 30),
            SensorNode("RADAR_FWD", "range", "m", 10, radar_fn, 0.4, (0, 150), 30),
            SensorNode("ULTRASONIC_FL", "range", "m", 10, ultrasonic_fl_fn, 0.02, (0, 4), 2),
            SensorNode("ULTRASONIC_RR", "range", "m", 10, ultrasonic_rr_fn, 0.02, (0, 4), 2),
            SensorNode("BATTERY_V", "voltage", "V", 1, battery_fn, 0.02, (9, 15), 0.5),
            SensorNode("TPMS_FL", "tire_pressure", "psi", 0.5, tpms_fn, 0.05, (15, 50), 1),
        ]

    def configure_attacks(self, attack_spec: str | dict):
        if isinstance(attack_spec, dict):
            attacks = attack_spec
        else:
            attacks = parse_attacks(attack_spec)
        for n in self.nodes:
            if n.node_id in attacks:
                n.attack_intervals = attacks[n.node_id]

    def step(self) -> tuple[float, list[CANFrame]]:
        """Advance SUMO by step_dt, update dynamics, and sample CAN bus."""
        traci.simulationStep()
        self.sim_time = round(self.sim_time + self.step_dt, 4)

        # Select ego vehicle if not set or left network
        vehs = traci.vehicle.getIDList()
        if not vehs:
            return self.sim_time, []

        if self.ego_id not in vehs:
            self.ego_id = vehs[0]
            if self.use_gui:
                try:
                    views = traci.gui.getIDList()
                    if views:
                        traci.gui.trackVehicle(views[0], self.ego_id)
                        traci.gui.setZoom(views[0], 1400)
                except Exception:
                    pass

        # Continuously extend route so ego vehicle does not despawn
        try:
            route_idx = traci.vehicle.getRouteIndex(self.ego_id)
            route = traci.vehicle.getRoute(self.ego_id)
            if route_idx >= len(route) - 4:
                curr_edge = traci.vehicle.getRoadID(self.ego_id)
                if not curr_edge.startswith(':'):
                    if not hasattr(self, "_cached_edges") or not self._cached_edges:
                        self._cached_edges = [e for e in traci.edge.getIDList() if not e.startswith(':')]
                    for _ in range(15):
                        dest = random.choice(self._cached_edges)
                        new_r = traci.simulation.findRoute(curr_edge, dest)
                        if new_r and len(new_r.edges) >= 5:
                            traci.vehicle.setRoute(self.ego_id, [curr_edge] + list(new_r.edges)[1:])
                            break
        except Exception:
            pass

        # Query SUMO physical dynamics
        pos = traci.vehicle.getPosition(self.ego_id)
        lon, lat = traci.simulation.convertGeo(pos[0], pos[1])
        spd = traci.vehicle.getSpeed(self.ego_id)
        heading = traci.vehicle.getAngle(self.ego_id)

        # Acceleration and yaw rate derivatives
        accel = (spd - self.last_speed) / self.step_dt if self.sim_time > self.step_dt else 0.0
        yaw_diff = (heading - self.last_heading)
        # Normalize angular diff [-180, 180]
        yaw_diff = (yaw_diff + 180) % 360 - 180
        yaw_rate = yaw_diff / self.step_dt

        # Steer angle estimate (proportional to yaw rate and speed)
        steer_angle = max(-500.0, min(500.0, yaw_rate * 4.0))

        # Leader distance & surrounding vehicles
        leader = traci.vehicle.getLeader(self.ego_id, 150.0)
        leader_dist = leader[1] if leader else 50.0

        # Query lateral lane position if available
        try:
            lat_offset = traci.vehicle.getLateralLanePosition(self.ego_id)
        except Exception:
            lat_offset = 0.0

        # Discover nearby traffic vehicles (within 60m radius)
        nearby_vehicles = []
        try:
            ego_x, ego_y = pos[0], pos[1]
            all_vehs = traci.vehicle.getIDList()
            for vid in all_vehs:
                if vid == self.ego_id:
                    continue
                v_pos = traci.vehicle.getPosition(vid)
                dx = v_pos[0] - ego_x
                dy = v_pos[1] - ego_y
                dist = math.hypot(dx, dy)
                if dist <= 65.0:
                    v_spd = traci.vehicle.getSpeed(vid)
                    v_angle = traci.vehicle.getAngle(vid)
                    # Rel coordinate in ego's frame: ego heading is 0 deg along +y (SUMO convention is 0 at north, clockwise)
                    rad = math.radians(heading)
                    rel_long = -dx * math.sin(rad) + dy * math.cos(rad)
                    rel_lat = dx * math.cos(rad) + dy * math.sin(rad)
                    nearby_vehicles.append({
                        "id": vid,
                        "rel_x": round(rel_lat, 2),    # lateral offset (meters, + is right)
                        "rel_z": round(rel_long, 2),   # longitudinal distance (meters, + is ahead)
                        "speed": round(v_spd, 2),
                        "distance": round(dist, 2)
                    })
        except Exception:
            pass

        prev_dyn = self.current_dynamics
        target_dyn = EgoDynamics(
            ts=self.sim_time,
            x=pos[0],
            y=pos[1],
            lon=lon,
            lat=lat,
            speed=spd,
            accel=accel,
            heading=heading,
            yaw_rate=yaw_rate,
            steer_angle=steer_angle,
            leader_dist=leader_dist,
            lat_offset=lat_offset,
            nearby_vehicles=nearby_vehicles
        )

        self.last_speed = spd
        self.last_heading = heading

        # Sample CAN nodes at sub-step resolution (up to 100Hz scheduler)
        frames: list[CANFrame] = []
        sub_ticks = 10  # 10 intervals within the 0.1s step
        sub_dt = self.step_dt / sub_ticks
        t_base = self.sim_time - self.step_dt

        for i in range(sub_ticks):
            t = round(t_base + (i + 1) * sub_dt, 4)
            alpha = (i + 1) / sub_ticks
            self.current_dynamics = EgoDynamics(
                ts=t,
                x=prev_dyn.x + alpha * (target_dyn.x - prev_dyn.x),
                y=prev_dyn.y + alpha * (target_dyn.y - prev_dyn.y),
                lon=prev_dyn.lon + alpha * (target_dyn.lon - prev_dyn.lon),
                lat=prev_dyn.lat + alpha * (target_dyn.lat - prev_dyn.lat),
                speed=prev_dyn.speed + alpha * (target_dyn.speed - prev_dyn.speed),
                accel=prev_dyn.accel + alpha * (target_dyn.accel - prev_dyn.accel),
                heading=target_dyn.heading,
                yaw_rate=prev_dyn.yaw_rate + alpha * (target_dyn.yaw_rate - prev_dyn.yaw_rate),
                steer_angle=prev_dyn.steer_angle + alpha * (target_dyn.steer_angle - prev_dyn.steer_angle),
                leader_dist=target_dyn.leader_dist,
                lat_offset=prev_dyn.lat_offset + alpha * (target_dyn.lat_offset - prev_dyn.lat_offset),
                nearby_vehicles=target_dyn.nearby_vehicles
            )

            for n in self.nodes:
                if t + 1e-9 >= self.next_fire[n.node_id]:
                    f_list = n.sample(t)
                    frames.extend(f_list)
                    self.next_fire[n.node_id] = t + n.period()

        frames.sort(key=lambda f: f.ts)
        return self.sim_time, frames
