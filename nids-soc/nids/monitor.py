"""Service de surveillance : exécute le pipeline en continu (simulation de laboratoire ou capture live)."""
import logging
import threading
import time

from .capture import LiveCapture
from .db import connect, get_settings
from .detector import process_flows
from .features import WindowAggregator
from .traffic_gen import LabTrafficGenerator

log = logging.getLogger("nids.monitor")


class MonitorService:
    def __init__(self, db_path, registry):
        self.db_path, self.registry = db_path, registry
        self.mode = None
        self.scenario = "mixed"
        self.running = False
        self.started_at = None
        self.batches = self.flows = 0
        self.last_error = None
        self._thread = self._capture = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._conn = None

    def status(self):
        return {"running": self.running, "mode": self.mode, "scenario": self.scenario,
                "started_at": self.started_at, "batches": self.batches, "flows": self.flows,
                "last_error": self.last_error,
                "packets_seen": getattr(self._capture, "packets", None)}

    def start(self, mode="simulation", scenario="mixed", interface="", bpf="ip"):
        with self._lock:
            if self.running:
                return
            self._stop.clear()
            self.mode, self.scenario, self.last_error = mode, scenario, None
            self.batches = self.flows = 0
            self.started_at = time.time()
            self._conn = connect(self.db_path)
            if mode == "capture":
                agg = WindowAggregator(float(get_settings(self._conn)["window_seconds"]))
                self._capture = LiveCapture(interface, bpf, lambda fl: self._ingest(fl, "capture", agg))
                self._capture.start()
            else:
                self._thread = threading.Thread(target=self._sim_loop, daemon=True, name="nids-sim")
                self._thread.start()
            self.running = True
            log.info("Surveillance démarrée (mode=%s, scénario=%s)", mode, scenario)

    def stop(self):
        with self._lock:
            if not self.running:
                return
            self._stop.set()
            if self._capture:
                self._capture.stop(); self._capture = None
            if self._thread:
                self._thread.join(timeout=5)
            self.running = False
            log.info("Surveillance arrêtée")

    def _ingest(self, flows, source, agg):
        conn = self._conn if threading.current_thread().name == "nids-sim" else connect(self.db_path)
        try:
            res = process_flows(conn, flows, source, get_settings(conn), self.registry, agg)
            self.batches += 1; self.flows += res["flows"]
        except Exception as exc:
            self.last_error = str(exc); log.exception("erreur pipeline")
        finally:
            if conn is not self._conn:
                conn.close()

    def _sim_loop(self):
        gen, agg = LabTrafficGenerator(int(time.time()) % 100000), None
        while not self._stop.is_set():
            settings = get_settings(self._conn)
            interval = max(1.0, float(settings.get("sim_interval", 2)))
            agg = agg or WindowAggregator(float(settings["window_seconds"]))
            flows = gen.live_batch(time.time(), interval, self.scenario)
            self._ingest(flows, "simulation", agg)
            self._stop.wait(interval)
