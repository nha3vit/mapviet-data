import csv
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
_PARENT_DIR = _PIPELINE_DIR.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))
if str(_PARENT_DIR) not in sys.path:
    sys.path.append(str(_PARENT_DIR))

try:
    from tools import alerts
    from tools import validate_alerts
    from tools import vietmap_decode as vmd
    from tools.build_clean_alerts import CAMERA_FMT, SIGN_HEADER_FMT, SIGN_POINT_FMT, build_clean_alerts
except ImportError:
    import alerts
    import validate_alerts
    import vietmap_decode as vmd
    from build_clean_alerts import CAMERA_FMT, SIGN_HEADER_FMT, SIGN_POINT_FMT, build_clean_alerts


def encode_line(text: str) -> bytes:
    return bytes(vmd.REVERSE_SUBSTITUTION[ch] for ch in text)


def _write_wyn_csv(path: Path, rows: list[dict]):
    fieldnames = ["lat", "lon", "kind", "sign_type", "speed_kmh", "heading"]
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _write_secrect_bin(path: Path, records: list[str], version: str = "20261125"):
    lines = [b"HEADER" + encode_line(version)]
    for rec in records:
        lines.append(encode_line(rec))
    path.write_bytes(b"\x83\x71".join(lines))


def _write_osm_gt(path: Path, traffic_signals: list[list[float]]):
    path.write_text(json.dumps({"traffic_signals": traffic_signals}), encoding="utf-8")


def _read_cameras(cams_path: Path) -> list[dict]:
    data = cams_path.read_bytes()
    size = struct.calcsize(CAMERA_FMT)
    cams = []
    for off in range(0, len(data), size):
        cid, lat_e7, lon_e7, speed, heading = struct.unpack_from(CAMERA_FMT, data, off)
        cams.append({
            "id": cid,
            "lat": lat_e7 / 1e7,
            "lon": lon_e7 / 1e7,
            "speed": speed,
            "heading": heading,
        })
    return cams


def _read_signs(signs_path: Path) -> list[dict]:
    data = signs_path.read_bytes()
    hdr_size = struct.calcsize(SIGN_HEADER_FMT)
    pt_size = struct.calcsize(SIGN_POINT_FMT)
    _, _, count, _, _, _ = struct.unpack_from(SIGN_HEADER_FMT, data, 0)
    signs = []
    for i in range(count):
        sid, lat_e7, lon_e7, heading, stype, speed, sub_type, flags, res = struct.unpack_from(
            SIGN_POINT_FMT, data, hdr_size + i * pt_size
        )
        signs.append({
            "id": sid,
            "lat": lat_e7 / 1e7,
            "lon": lon_e7 / 1e7,
            "heading": heading,
            "sign_type": stype,
            "speed": speed,
            "sub_type": sub_type,
            "flags": flags,
            "reserved": res,
        })
    return signs


class TestBuildCleanAlertsRules(unittest.TestCase):
    def _run_build(self, tmp: Path, wyn_rows, vm_records, osm_signals=None, pass_none_wyn: bool = False):
        wyn_csv = None if pass_none_wyn else (tmp / "wyn.csv")
        secrect_bin = tmp / "secrect.bin"
        osm_gt = tmp / "osm_gt.json"
        empty_curated = tmp / "curated_empty"
        empty_curated.mkdir(parents=True, exist_ok=True)
        out_dir = tmp / "out"

        if wyn_csv is not None:
            _write_wyn_csv(wyn_csv, wyn_rows)
        _write_secrect_bin(secrect_bin, vm_records)
        _write_osm_gt(osm_gt, osm_signals or [])

        build_clean_alerts(
            wyn_csv=wyn_csv,
            secrect_bin=secrect_bin,
            output_dir=out_dir,
            version_str="2026.11.29.0001",
            alerts_only=True,
            curated_dir=empty_curated,
            osm_gt_path=osm_gt,
            sign_output=False,
        )
        stats = json.loads((out_dir / "stats.json").read_text(encoding="utf-8"))
        cams = _read_cameras(out_dir / "cameras.bin")
        signs = _read_signs(out_dir / "signs.bin")
        return cams, signs, stats

    def test_type4_without_wyn_promoted_to_camera_and_drops_osm_signal_within_60m(self):
        with tempfile.TemporaryDirectory() as td:
            cams, signs, stats = self._run_build(
                Path(td),
                wyn_rows=[],
                pass_none_wyn=True,
                vm_records=[
                    "105.854200,21.028550,4,0,0,90",   # ~5.5m từ đèn OSM -> thành camera & loại đèn OSM
                    "105.854200,21.035000,4,0,0,180",  # Type 4 độc lập -> giữ làm camera
                ],
                osm_signals=[
                    [21.028500, 105.854200],  # trùng VM Type 4 -> BỎ
                    [21.080000, 105.880000],  # không có camera VietMap -> GIỮ
                ],
            )
            self.assertEqual(len(cams), 2)
            self.assertEqual(stats["counts_by_source_and_type"]["VietMap"]["type4_redlight_cam"], 1)
            self.assertEqual(stats["counts_by_source_and_type"]["VietMap"]["type4_surveillance_cam"], 1)
            self.assertEqual(stats["counts_by_source_and_type"]["VietMap"]["camera_total"], 2)
            self.assertEqual(stats["light_cleanup"]["dropped_vm4_cam_osm_light"], 1)
            self.assertEqual(len(signs), 1)
            self.assertEqual(signs[0]["sign_type"], 6)
            self.assertAlmostEqual(signs[0]["lat"], 21.080000, places=5)

    def test_type4_respects_type11_priority_and_inherits_speed_safely(self):
        with tempfile.TemporaryDirectory() as td:
            cams, _, stats = self._run_build(
                Path(td),
                wyn_rows=[
                    # 1. WYN speed camera heading 90
                    {"lat": "21.040000", "lon": "105.840000", "kind": "camera", "sign_type": "4", "speed_kmh": "60", "heading": "90"},
                    # 2. WYN redlight/surveillance camera heading 10
                    {"lat": "21.045000", "lon": "105.840000", "kind": "camera", "sign_type": "4", "speed_kmh": "-1", "heading": "10"},
                    # 3. WYN camera heading 10 where both Type 4 and Type 11 exist in opposite heading 190
                    {"lat": "21.050000", "lon": "105.840000", "kind": "camera", "sign_type": "4", "speed_kmh": "80", "heading": "10"},
                ],
                vm_records=[
                    # Cùng hướng (~11m <= 30m) với Type 4 ở cluster 1 -> giữ 1 bản ghi Type 4 và bỏ bản WYN trùng
                    "105.840000,21.040100,4,0,0,100",
                    # Ngược hướng (~22m <= 40m) -> kế thừa tốc độ 60
                    "105.840000,21.040200,4,0,0,270",
                    # Ngược hướng (~22m <= 40m) cạnh WYN(-1) + đèn OSM -> -1
                    "105.840000,21.045200,4,0,0,190",
                    # Type 4 xuất hiện trước Type 11 nhưng Type 11 ưu tiên hơn
                    "105.840000,21.050150,4,0,0,190",
                    "105.840000,21.050180,11,0,0,190",
                ],
                osm_signals=[[21.045050, 105.840000]],
            )
            vm_stat = stats["counts_by_source_and_type"]["VietMap"]
            self.assertEqual(vm_stat["camera_type11"], 1)
            self.assertEqual(vm_stat["type4_dropped_dup"], 1)
            self.assertGreaterEqual(vm_stat["camera_total"], 4)
            opp_speed = [c for c in cams if abs(c["lat"] - 21.040200) < 1e-5]
            self.assertEqual(len(opp_speed), 1)
            self.assertEqual(opp_speed[0]["speed"], 60)
            self.assertEqual(opp_speed[0]["heading"], 270)
            # Đảm bảo Type 11 (21.050180) thắng Type 4 (21.050150) khi cùng hướng 190
            cluster_3 = [c for c in cams if 21.0499 < c["lat"] < 21.0505]
            self.assertEqual(len(cluster_3), 2)
            self.assertTrue(any(abs(c["lat"] - 21.050180) < 1e-5 for c in cluster_3))

    def test_type11_heading_aware_dedup_30m_preserves_opposite_heading(self):
        with tempfile.TemporaryDirectory() as td:
            cams, _, stats = self._run_build(
                Path(td),
                wyn_rows=[
                    {"lat": "21.060000", "lon": "105.850000", "kind": "camera", "sign_type": "4", "speed_kmh": "80", "heading": "90"},
                ],
                vm_records=[
                    "105.850000,21.060200,11,0,0,110",  # ~22m cùng hướng -> Type 11 vào và kế thừa tốc độ 80
                    "105.850000,21.060210,11,0,0,270",  # ~23m ngược hướng -> giữ riêng (-1)
                ],
            )
            self.assertEqual(len(cams), 2)
            spd_cams = [c for c in cams if c["speed"] == 80]
            opp_cams = [c for c in cams if c["speed"] == -1]
            self.assertEqual(len(spd_cams), 1)
            self.assertEqual(len(opp_cams), 1)
            self.assertEqual(opp_cams[0]["heading"], 270)
            self.assertEqual(stats["counts_by_source_and_type"]["VietMap"]["camera_total"], 2)

    def test_type8_toll_dedup_300m(self):
        with tempfile.TemporaryDirectory() as td:
            _, signs, stats = self._run_build(
                Path(td),
                wyn_rows=[
                    {"lat": "21.070000", "lon": "105.860000", "kind": "sign", "sign_type": "5", "speed_kmh": "0", "heading": "0"},
                ],
                vm_records=[
                    "105.860000,21.071800,8,0,0,0",  # ~200m <= 300m -> dropped
                    "105.860000,21.073200,8,0,0,0",  # ~355m > 300m -> kept
                ],
            )
            tolls = [s for s in signs if s["sign_type"] == 5]
            self.assertEqual(len(tolls), 2)
            self.assertEqual(stats["counts_by_source_and_type"]["VietMap"]["toll"], 1)

    def test_wyn_odd_speed_normalized_and_noise_signs_dropped(self):
        with tempfile.TemporaryDirectory() as td:
            cams, signs, _ = self._run_build(
                Path(td),
                wyn_rows=[
                    {"lat": "21.080000", "lon": "105.870000", "kind": "camera", "sign_type": "4", "speed_kmh": "104", "heading": "90"},
                    {"lat": "21.090000", "lon": "105.870000", "kind": "camera", "sign_type": "4", "speed_kmh": "92", "heading": "180"},
                    {"lat": "21.100000", "lon": "105.870000", "kind": "sign", "sign_type": "2", "speed_kmh": "0", "heading": "0"},
                    {"lat": "21.110000", "lon": "105.870000", "kind": "sign", "sign_type": "3", "speed_kmh": "0", "heading": "0"},
                    {"lat": "21.120000", "lon": "105.870000", "kind": "sign", "sign_type": "10", "speed_kmh": "0", "heading": "0"},
                ],
                vm_records=[
                    "105.870000,21.130000,7,0,0,0",
                    "105.870000,21.140000,10,0,0,0",
                ],
            )
            self.assertEqual(len(cams), 2)
            self.assertTrue(all(c["speed"] == -1 for c in cams))
            self.assertEqual(signs, [])

    def test_alerts_py_visual_only_flags_and_wyn_kdc_skip(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wyn_csv = tmp / "wyn.csv"
            secrect_bin = tmp / "secrect.bin"
            _write_wyn_csv(wyn_csv, [
                {"lat": "21.100000", "lon": "105.870000", "kind": "sign", "sign_type": "2", "speed_kmh": "0", "heading": "0"},
                {"lat": "21.110000", "lon": "105.870000", "kind": "sign", "sign_type": "3", "speed_kmh": "0", "heading": "0"},
                {"lat": "21.120000", "lon": "105.870000", "kind": "sign", "sign_type": "10", "speed_kmh": "0", "heading": "0"},
            ])
            _write_secrect_bin(secrect_bin, [
                "105.850000,21.020000,4,0,0,90",
                "105.850000,21.030000,7,0,0,0",
                "105.850000,21.040000,10,0,0,0",
            ])
            vm_pts, _ = alerts.load_vietmap_alerts(secrect_bin)
            wyn_pts = alerts.load_wyn_alerts(wyn_csv)
            self.assertEqual(len(vm_pts), 3)
            self.assertTrue(all(p.flags == 1 for p in vm_pts))
            self.assertEqual(len(wyn_pts), 1)
            self.assertEqual(wyn_pts[0].sign_type, 10)
            self.assertEqual(wyn_pts[0].flags, 1)

    def test_type4_ignores_perpendicular_overpass_and_never_inherits_40_kmh(self):
        with tempfile.TemporaryDirectory() as td:
            cams, _, _ = self._run_build(
                Path(td),
                wyn_rows=[
                    # Camera cao tốc CT.04 cắt ngang (102°, 120 km/h) bên trên ĐT.391 (170°/350°)
                    {"lat": "20.846072", "lon": "106.378200", "kind": "camera", "sign_type": "", "speed_kmh": "120", "heading": "102"},
                    # Camera nhánh rẽ 40 km/h hướng 188° cạnh CT.04 (86°) và một điểm đối diện 8°
                    {"lat": "20.858680", "lon": "106.299400", "kind": "camera", "sign_type": "", "speed_kmh": "40", "heading": "188"},
                ],
                vm_records=[
                    # ĐT.391 hướng 170° và 350°: cắt vuông góc (68° / 112°) -> KHÔNG được kế thừa tốc độ 120 từ CT.04 102°
                    "106.378202,20.846073,4,0,0,170",
                    "106.378287,20.846081,4,0,0,350",
                    # CT.04 hướng 86° cắt ngang 188° -> giữ camera CT.04 và KHÔNG kế thừa 40 km/h
                    "106.299684,20.858729,4,0,0,86",
                    # Đối hướng 8° của 188° (180°) -> giữ camera và KHÔNG kế thừa <= 40 km/h (phải quy về -1)
                    "106.299410,20.858700,4,0,0,8",
                ],
            )
            # Cả 4 điểm VM Type 4 đều được bảo toàn cùng 2 điểm WYN = 6 camera; không điểm Type 4 nào lây tốc độ 120 hay 40
            self.assertEqual(len(cams), 6)
            for hd in (170, 350, 86, 8):
                pt = [c for c in cams if c["heading"] == hd]
                self.assertEqual(len(pt), 1)
                self.assertEqual(pt[0]["speed"], -1)

    def test_restores_40_and_45_speed_signs_per_vietmap_standard(self):
        with tempfile.TemporaryDirectory() as td:
            _, signs, stats = self._run_build(
                Path(td),
                wyn_rows=[],
                vm_records=[
                    "105.840000,21.040000,1,25,0,90",   # < 30 -> bỏ
                    "105.841000,21.040000,1,40,0,90",   # 40 km/h -> giữ theo chuẩn VietMap
                    "105.842000,21.040000,1,45,0,90",   # 45 km/h -> giữ theo chuẩn VietMap
                    "105.843000,21.040000,1,60,0,90",   # 60 km/h -> giữ
                    "105.844000,21.040000,1,130,0,90",  # > 120 -> bỏ
                ],
            )
            speeds = sorted(s["speed"] for s in signs if s["sign_type"] == 1)
            self.assertEqual(speeds, [40, 45, 60])
            self.assertEqual(stats["counts_by_source_and_type"]["VietMap"]["speed"], 3)

    def test_osm_rail_bridge_danger_filter_and_wyn_st2_verification(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wyn_csv = tmp / "wyn.csv"
            secrect_bin = tmp / "secrect.bin"
            curated = tmp / "curated"
            curated.mkdir(parents=True, exist_ok=True)
            danger_refs = tmp / "osm_danger_refs.json"
            out_dir = tmp / "out"

            _write_wyn_csv(wyn_csv, [
                # st=2 khớp existing_cameras -> vào cameras.bin + kế thừa tốc độ 60
                {"lat": "21.050000", "lon": "105.850000", "kind": "sign", "sign_type": "2", "speed_kmh": "0", "heading": "15"},
                # st=2 không khớp VM4 hay existing -> bị loại
                {"lat": "21.090000", "lon": "105.890000", "kind": "sign", "sign_type": "2", "speed_kmh": "0", "heading": "90"},
                # Đèn giao thông hd=15 -> quy về 0xFFFF
                {"lat": "21.060000", "lon": "105.860000", "kind": "light", "sign_type": "", "speed_kmh": "0", "heading": "15"},
            ])
            (curated / "existing_cameras.csv").write_text(
                "lat,lon,speed_limit,heading\n21.050050,105.850000,60,180\n",
                encoding="utf-8",
            )
            _write_secrect_bin(secrect_bin, [
                "105.851000,21.051000,7,0,0,90",   # Type 7 gần rail_node -> giữ thành danger sign (type=10, sub=7)
                "105.852000,21.052000,10,0,0,0",   # Type 10 gần bridge_way -> giữ thành danger sign (type=10, sub=7)
                "105.870000,21.070000,10,0,0,0",   # Type 10 xa rail/bridge -> loại bỏ
            ])
            danger_refs.write_text(json.dumps({
                "rail_nodes": [[21.051020, 105.851020]],
                "rail_ways": [],
                "bridge_ways": [[[21.051900, 105.851900], [21.052100, 105.852100]]],
            }), encoding="utf-8")

            stats = build_clean_alerts(
                wyn_csv=wyn_csv,
                secrect_bin=secrect_bin,
                output_dir=out_dir,
                version_str="2026.11.28.0001",
                alerts_only=True,
                curated_dir=curated,
                osm_danger_refs_path=danger_refs,
                sign_output=False,
            )
            cams = _read_cameras(out_dir / "cameras.bin")
            signs = _read_signs(out_dir / "signs.bin")

            self.assertEqual(len(cams), 1)
            self.assertEqual(cams[0]["speed"], 60)
            lights = [s for s in signs if s["sign_type"] == 6]
            self.assertEqual(len(lights), 1)
            self.assertEqual(lights[0]["heading"], 0xFFFF)

            dangers = [s for s in signs if s["sign_type"] == 10 and s["sub_type"] == 7]
            self.assertEqual(len(dangers), 2)
            self.assertEqual(stats["counts_by_source_and_type"]["VietMap"]["danger_rail_bridge"], 2)


    def test_light_cleanup_drops_motorway_bridge_osm_only_and_midblock_lights(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            roadsen_tsv = tmp / "roadsen.tsv"
            danger_refs = tmp / "osm_danger_refs.json"
            # Tạo 1 ngã tư thật tại (21.03000, 105.85000) gồm 3 nhánh roadsen gặp nhau ở cùng tọa độ
            # và 1 đoạn đường thẳng dài > 300m không có ngã tư tại (21.01000, 105.85000)
            roadsen_rows = [
                # Nhánh 1, 2, 3 giao tại (21.03000, 105.85000) -> deg = 3
                "1\t0\tPho A\t0\t0\t50\t50\t105.85000\t21.02800\t105.85000\t21.03000",
                "2\t0\tPho A\t0\t0\t50\t50\t105.85000\t21.03000\t105.85000\t21.03200",
                "3\t0\tPho B\t0\t0\t50\t50\t105.85000\t21.03000\t105.85200\t21.03000",
                # Đoạn giữa đường (midblock) không có ngã tư gần (21.01000, 105.85000)
                "4\t0\tQL1\t0\t0\t60\t60\t105.85000\t21.00500\t105.85000\t21.01500",
            ]
            roadsen_tsv.write_text("\n".join(roadsen_rows) + "\n", encoding="utf-8")

            danger_refs.write_text(json.dumps({
                "rail_nodes": [],
                "rail_ways": [],
                "bridge_ways": [[[21.02000, 105.84000], [21.02000, 105.84200]]],
                "motorway_ways": [[[21.02500, 105.84000], [21.02500, 105.84200]]],
                "ped_signal_coords": [[21.01200, 105.85000]],
            }), encoding="utf-8")

            wyn_csv = tmp / "wyn.csv"
            secrect_bin = tmp / "secrect.bin"
            osm_gt = tmp / "osm_gt.json"
            empty_curated = tmp / "curated_empty"
            empty_curated.mkdir(parents=True, exist_ok=True)
            out_dir = tmp / "out"

            # Gồm 6 vị trí đèn:
            # 1) (21.02500, 105.84100): WYN + OSM trên cao tốc -> bỏ (L1 motorway)
            # 2) (21.02000, 105.84100): WYN + OSM trên cầu -> bỏ (L1 bridge)
            # 3) (21.01000, 105.85000): WYN + OSM midblock gần WYN cam, không có ngã tư -> bỏ (L3b)
            # 4) (21.01200, 105.85000): WYN + OSM đèn đi bộ midblock không có ngã tư -> bỏ (L3b ped)
            # 5) (21.03100, 105.85000): Chỉ có OSM (không WYN), cách VM Type 11 ~10m -> bỏ (L3a)
            # 6) (21.03000, 105.85000): WYN + OSM đúng ngã tư roadsen, không gần VM11 -> GIỮ
            _write_wyn_csv(wyn_csv, [
                {"lat": "21.02500", "lon": "105.84100", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "15"},
                {"lat": "21.02000", "lon": "105.84100", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "15"},
                {"lat": "21.01000", "lon": "105.85000", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "15"},
                {"lat": "21.01005", "lon": "105.85000", "kind": "camera", "sign_type": "0", "speed_kmh": "60", "heading": "0"},
                {"lat": "21.01200", "lon": "105.85000", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "15"},
                {"lat": "21.03000", "lon": "105.85000", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "15"},
            ])
            _write_secrect_bin(secrect_bin, [
                "105.85000,21.03105,11,0,0,0",  # VM Type 11 cách đèn OSM #5 chỉ ~5.5m
            ])
            _write_osm_gt(osm_gt, [
                [21.02500, 105.84100],
                [21.02000, 105.84100],
                [21.01000, 105.85000],
                [21.01200, 105.85000],
                [21.03100, 105.85000],
                [21.03000, 105.85000],
            ])

            build_clean_alerts(
                wyn_csv=wyn_csv,
                secrect_bin=secrect_bin,
                output_dir=out_dir,
                version_str="2026.11.28.0001",
                alerts_only=True,
                curated_dir=empty_curated,
                osm_gt_path=osm_gt,
                sign_output=False,
                roadsen_tsv_path=roadsen_tsv,
                osm_danger_refs_path=danger_refs,
            )
            stats = json.loads((out_dir / "stats.json").read_text(encoding="utf-8"))
            signs = _read_signs(out_dir / "signs.bin")
            lights = [s for s in signs if s["sign_type"] == 6]
            self.assertEqual(len(lights), 1)
            self.assertAlmostEqual(lights[0]["lat"], 21.03000, places=4)
            self.assertEqual(stats["light_cleanup"]["dropped_motorway"], 1)
            self.assertEqual(stats["light_cleanup"]["dropped_bridge"], 1)
            self.assertEqual(stats["light_cleanup"]["dropped_no_junc_cam_or_ped"], 1)
            self.assertEqual(stats["light_cleanup"]["dropped_wyn_only_cam_osm_light"], 1)
            self.assertEqual(stats["light_cleanup"]["dropped_vm11_cam_osm_light"], 1)

    def test_camera_precedence_vm_and_wyn_drop_osm_light_keeps_pure_osm_when_neither_present(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            roadsen_tsv = tmp / "roadsen.tsv"
            # Tạo 4 ngã tư thật (deg=3) cách xa nhau để L3b không loại dựa vào ngã tư
            roadsen_rows = []
            for idx, base_lat in enumerate((21.10000, 21.12000, 21.14000, 21.16000), start=1):
                lo = 105.85000
                roadsen_rows.append(f"{idx*10+1}\t0\tP{idx}\t0\t0\t50\t50\t{lo}\t{base_lat-0.002}\t{lo}\t{base_lat}")
                roadsen_rows.append(f"{idx*10+2}\t0\tP{idx}\t0\t0\t50\t50\t{lo}\t{base_lat}\t{lo}\t{base_lat+0.002}")
                roadsen_rows.append(f"{idx*10+3}\t0\tN{idx}\t0\t0\t50\t50\t{lo}\t{base_lat}\t{lo+0.002}\t{base_lat}")
            roadsen_tsv.write_text("\n".join(roadsen_rows) + "\n", encoding="utf-8")

            wyn_csv = tmp / "wyn.csv"
            secrect_bin = tmp / "secrect.bin"
            osm_gt = tmp / "osm_gt.json"
            empty_curated = tmp / "curated_empty"
            empty_curated.mkdir(parents=True, exist_ok=True)
            out_dir = tmp / "out"

            # Điểm 1 (21.10): VM Type 11 cam + WYN cam + WYN light(hd=15)/OSM -> giữ camera, BỎ đèn OSM
            # Điểm 2 (21.12): Không có VM + WYN cam(-1) + WYN light(hd=15)/OSM -> giữ camera WYN, BỎ đèn OSM
            # Điểm 3 (21.14): Không có VM + WYN light(hd=90) (không có WYN cam) + OSM -> lấy WYN, bỏ trùng OSM -> giữ 1 đèn
            # Điểm 4 (21.16): Cả VM và WYN đều không có -> lấy đèn OSM -> giữ 1 đèn
            # Điểm 5 (21.18): VM Type 4 + WYN cam(-1) + WYN light(hd=15)/OSM -> giữ camera, BỎ đèn OSM (không để Type 4 chặn)
            _write_wyn_csv(wyn_csv, [
                {"lat": "21.10000", "lon": "105.85000", "kind": "camera", "sign_type": "0", "speed_kmh": "-1", "heading": "0"},
                {"lat": "21.10005", "lon": "105.85000", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "15"},
                {"lat": "21.12000", "lon": "105.85000", "kind": "camera", "sign_type": "0", "speed_kmh": "-1", "heading": "0"},
                {"lat": "21.12005", "lon": "105.85000", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "15"},
                {"lat": "21.14000", "lon": "105.85000", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "90"},
                {"lat": "21.18000", "lon": "105.85000", "kind": "camera", "sign_type": "0", "speed_kmh": "-1", "heading": "0"},
                {"lat": "21.18005", "lon": "105.85000", "kind": "light", "sign_type": "6", "speed_kmh": "0", "heading": "15"},
            ])
            _write_secrect_bin(secrect_bin, [
                "105.85000,21.10002,11,0,0,0",
                "105.85000,21.18002,4,0,0,0",
            ])
            _write_osm_gt(osm_gt, [
                [21.10005, 105.85000],
                [21.12005, 105.85000],
                [21.14005, 105.85000],
                [21.16000, 105.85000],
                [21.18005, 105.85000],
            ])
            # Ngã tư cho điểm 5 trong roadsen
            roadsen_tsv.write_text(
                roadsen_tsv.read_text(encoding="utf-8")
                + "51\t0\tP5\t0\t0\t50\t50\t105.85000\t21.17800\t105.85000\t21.18000\n"
                + "52\t0\tP5\t0\t0\t50\t50\t105.85000\t21.18000\t105.85000\t21.18200\n"
                + "53\t0\tN5\t0\t0\t50\t50\t105.85000\t21.18000\t105.85200\t21.18000\n",
                encoding="utf-8",
            )

            build_clean_alerts(
                wyn_csv=wyn_csv,
                secrect_bin=secrect_bin,
                output_dir=out_dir,
                version_str="2026.11.29.0001",
                alerts_only=True,
                curated_dir=empty_curated,
                osm_gt_path=osm_gt,
                sign_output=False,
                roadsen_tsv_path=roadsen_tsv,
            )
            stats = json.loads((out_dir / "stats.json").read_text(encoding="utf-8"))
            cams = _read_cameras(out_dir / "cameras.bin")
            signs = _read_signs(out_dir / "signs.bin")
            lights = [s for s in signs if s["sign_type"] == 6]
            self.assertEqual(len(cams), 3)
            # Điểm 1 (21.10): VM Type 11 cam + WYN cam -> dropped_vm_and_wyn_cam_light
            # Điểm 2 (21.12): Không có VM + WYN cam(-1) -> dropped_wyn_only_cam_osm_light
            # Điểm 5 (21.18): VM Type 4 cam + WYN cam(-1) -> dropped_vm_and_wyn_cam_light
            # Chỉ giữ đèn ở điểm 3 (21.14) và điểm 4 (21.16)
            light_lats = sorted(round(l["lat"], 3) for l in lights)
            self.assertEqual(light_lats, [21.14, 21.16])
            self.assertEqual(stats["light_cleanup"]["dropped_vm_and_wyn_cam_light"], 2)
            self.assertEqual(stats["light_cleanup"]["dropped_wyn_only_cam_osm_light"], 1)

    def test_roadsen_snapper_ignores_distant_cross_street_and_snaps_main_road(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            roadsen_tsv = tmp / "roadsen.tsv"
            # Đường chính chạy Bắc-Nam (heading 0) đi qua (21.04000, 105.86000)
            # Đường cắt ngang Đông-Tây (heading 90) cách camera ~27m về phía Bắc
            roadsen_rows = [
                "10\t0\tCao toc\t0\t0\t100\t100\t105.86000\t21.03800\t105.86000\t21.04200",
                "11\t0\tDuong ngang\t0\t0\t50\t50\t105.85900\t21.04024\t105.86100\t21.04024",
            ]
            roadsen_tsv.write_text("\n".join(roadsen_rows) + "\n", encoding="utf-8")

            wyn_csv = tmp / "wyn.csv"
            secrect_bin = tmp / "secrect.bin"
            osm_gt = tmp / "osm_gt.json"
            empty_curated = tmp / "curated_empty"
            empty_curated.mkdir(parents=True, exist_ok=True)
            out_dir = tmp / "out"

            # Camera WYN lệch 4m khỏi đường chính, hướng nhiễu 65° (lệch >60° so với 0°, gần 90° đường ngang 27m)
            _write_wyn_csv(wyn_csv, [
                {"lat": "21.04000", "lon": "105.86004", "kind": "camera", "sign_type": "0", "speed_kmh": "100", "heading": "65"},
            ])
            _write_secrect_bin(secrect_bin, [])
            _write_osm_gt(osm_gt, [])

            build_clean_alerts(
                wyn_csv=wyn_csv,
                secrect_bin=secrect_bin,
                output_dir=out_dir,
                version_str="2026.11.28.0002",
                alerts_only=True,
                curated_dir=empty_curated,
                osm_gt_path=osm_gt,
                sign_output=False,
                roadsen_tsv_path=roadsen_tsv,
            )
            cams = _read_cameras(out_dir / "cameras.bin")
            self.assertEqual(len(cams), 1)
            # Phải bắt theo đường chính Bắc-Nam (heading 0), không bị đường ngang 27m làm giữ góc 65°
            self.assertEqual(cams[0]["heading"], 0)

    def test_validate_alerts_passes_with_type4_and_type11_without_wyn(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            secrect_bin = tmp / "secrect.bin"
            osm_gt = tmp / "osm_gt.json"
            curated = tmp / "curated"
            curated.mkdir(parents=True, exist_ok=True)
            out_dir = tmp / "out"

            _write_secrect_bin(secrect_bin, [
                "106.540641,20.989626,4,0,1,189",
                "106.540708,20.989661,4,0,1,100",
                "106.541977,20.998270,11,0,1,1",
                "105.840000,21.040000,1,40,1,90",
                "105.845000,21.045000,8,0,1,0",
            ])
            _write_osm_gt(osm_gt, [
                [20.989650, 106.540660],  # Trùng VM Type 4 -> bị loại
                [21.070000, 105.870000],  # Ngoài vùng camera -> được giữ
            ])

            build_clean_alerts(
                wyn_csv=None,
                secrect_bin=secrect_bin,
                output_dir=out_dir,
                version_str="2026.11.29.0002",
                alerts_only=True,
                curated_dir=curated,
                osm_gt_path=osm_gt,
                sign_output=False,
            )
            errors = validate_alerts.validate_alerts_dir(out_dir, vietmap_path=secrect_bin)
            self.assertEqual(errors, [])

    def test_existing_camera_mismatched_speed_and_quantized_dup_filtered_by_roadsen(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            roadsen_tsv = tmp / "roadsen.tsv"
            roadsen_tsv.write_text(
                "10\t0\tCao toc HN-HP\t0\t0\t120\t120\t106.54000\t20.79000\t106.55000\t20.79000\n",
                encoding="utf-8",
            )
            secrect_bin = tmp / "secrect.bin"
            curated = tmp / "curated"
            curated.mkdir(parents=True, exist_ok=True)
            out_dir = tmp / "out"

            # VM Type 4 tại (20.79000, 106.54500) hướng 90 (tốc độ đường = 120)
            _write_secrect_bin(secrect_bin, ["106.545000,20.790000,4,0,1,90"])
            # existing_cameras có:
            # 1) bản sao lượng tử cách 0.7m (20.790006, 106.545000) bị lệch hướng 210 & tốc độ sai 60 (trái với 120)
            # 2) điểm xa 500m tốc độ đúng 120 -> giữ nguyên 120
            (curated / "existing_cameras.csv").write_text(
                "lat,lon,speed_limit,heading\n"
                "20.790006,106.545000,60,210\n"
                "20.790000,106.549500,120,90\n",
                encoding="utf-8",
            )

            build_clean_alerts(
                wyn_csv=None,
                secrect_bin=secrect_bin,
                output_dir=out_dir,
                version_str="2026.11.29.0003",
                alerts_only=True,
                curated_dir=curated,
                roadsen_tsv_path=roadsen_tsv,
                sign_output=False,
            )
            cams = _read_cameras(out_dir / "cameras.bin")
            self.assertEqual(len(cams), 2)
            vm_cam = [c for c in cams if abs(c["lon"] - 106.545) < 1e-4][0]
            ex_cam = [c for c in cams if abs(c["lon"] - 106.5495) < 1e-4][0]
            self.assertEqual(vm_cam["speed"], -1)
            self.assertEqual(ex_cam["speed"], 120)


if __name__ == "__main__":
    unittest.main()
