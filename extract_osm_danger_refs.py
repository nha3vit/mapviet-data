#!/usr/bin/env python3
"""
extract_osm_danger_refs.py — Trích xuất tham chiếu OSM phục vụ build-alerts:
  - Giao cắt đường sắt (railway=level_crossing|rail) & cầu (bridge=*) -> lọc VM Type 7 & Type 10.
  - Cao tốc (highway=motorway|motorway_link) & nút đèn đi bộ (crossing/pedestrian_crossing)
    -> loại bỏ đèn tín hiệu ảo trên cao tốc, cầu vượt hoặc vạch đi bộ giữa đoạn trùng camera VietMap.
"""

from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path


def extract_osm_danger_refs(pbf_path: Path, out_path: Path) -> dict:
    import osmium

    rail_nodes: list[list[float]] = []
    rail_ways: list[list[list[float]]] = []
    bridge_ways: list[list[list[float]]] = []
    motorway_ways: list[list[list[float]]] = []
    ped_signal_coords: list[list[float]] = []

    class Handler(osmium.SimpleHandler):
        def node(self, n):
            if not n.location.valid() or len(n.tags) == 0:
                return
            rw = n.tags.get("railway")
            if rw in ("level_crossing", "crossing"):
                rail_nodes.append([round(n.location.lat, 6), round(n.location.lon, 6)])
            if n.tags.get("highway") == "traffic_signals":
                cr = n.tags.get("crossing")
                ts = n.tags.get("traffic_signals")
                if cr in ("traffic_signals", "zebra", "marked") or ts == "pedestrian_crossing":
                    ped_signal_coords.append([round(n.location.lat, 6), round(n.location.lon, 6)])

        def way(self, w):
            if len(w.tags) == 0 or len(w.nodes) < 2:
                return
            rw = w.tags.get("railway")
            br = w.tags.get("bridge")
            hw = w.tags.get("highway")
            is_rail = rw in ("rail", "narrow_gauge", "light_rail", "tram", "subway")
            is_bridge = bool(hw and br and br.lower() not in ("no", "false", "0"))
            is_motorway = hw in ("motorway", "motorway_link")
            if not (is_rail or is_bridge or is_motorway):
                return
            pts = []
            for nd in w.nodes:
                if nd.location.valid():
                    pts.append([round(nd.location.lat, 6), round(nd.location.lon, 6)])
            if len(pts) < 2:
                return
            if is_rail:
                rail_ways.append(pts)
            if is_bridge:
                bridge_ways.append(pts)
            if is_motorway:
                motorway_ways.append(pts)

    Handler().apply_file(str(pbf_path), locations=True)
    payload = {
        "rail_nodes": rail_nodes,
        "rail_ways": rail_ways,
        "bridge_ways": bridge_ways,
        "motorway_ways": motorway_ways,
        "ped_signal_coords": ped_signal_coords,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if str(out_path).endswith(".gz"):
        out_path.write_bytes(gzip.compress(raw, compresslevel=6))
    else:
        out_path.write_bytes(raw)
    return {
        "rail_nodes": len(rail_nodes),
        "rail_ways": len(rail_ways),
        "bridge_ways": len(bridge_ways),
        "motorway_ways": len(motorway_ways),
        "ped_signal_coords": len(ped_signal_coords),
        "bytes": out_path.stat().st_size,
    }


def main():
    parser = argparse.ArgumentParser(description="Trích xuất OSM rail/bridge/motorway/ped refs từ .osm.pbf")
    parser.add_argument("pbf", type=Path, help="Đường dẫn vietnam.osm.pbf")
    parser.add_argument("out", type=Path, help="Đường dẫn file .json hoặc .json.gz đầu ra")
    args = parser.parse_args()
    stats = extract_osm_danger_refs(args.pbf, args.out)
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
