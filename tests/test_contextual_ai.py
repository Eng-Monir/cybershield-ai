"""Regression tests for contextual review and its HTTP fallback."""
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen
from unittest.mock import Mock

from demo import demo
from engine import RULES
from local_ai import LABELS, RULE_OPTIONS, review
from server import make_server
from store import Store

class Fake:
    def __init__(self, obj):
        self.obj = obj
        self.request = None
    def open(self, req, timeout):
        self.request = req
        return io.BytesIO(json.dumps(self.obj).encode())

def fake_choice(choice):
    return Fake({"done": True, "done_reason": "stop", "response": json.dumps({"next_step": choice})})

def alert(rule):
    kind = {"AUTH_BURST": "login_failed", "AUTH_SUCCESS_AFTER_FAILURES": "login_success",
            "MALWARE_SIGNAL": "malware_detected", "PRIVILEGE_CHANGE": "privilege_changed"}[rule]
    return {"rule": rule, "severity": RULES[rule][0], "evidence": [{"event_type": kind,
            "detail": "private-data-marker", "account": "account-marker", "source_ip": "192.0.2.123",
            "asset": "asset-marker"}]}

class ContextTests(unittest.TestCase):
    def test_catalog_covers_rules(self):
        self.assertEqual(set(RULES), set(RULE_OPTIONS))
        for allowed in RULE_OPTIONS.values():
            self.assertEqual(len(set(allowed)), 2)
            self.assertTrue(set(allowed) <= set(LABELS))

    def test_all_valid_contextual_choices(self):
        for rule, allowed in RULE_OPTIONS.items():
            for choice in allowed:
                with self.subTest(rule=rule, choice=choice):
                    result = review(alert(rule), opener=fake_choice(choice))
                    self.assertEqual(result["choice"], choice)
                    self.assertEqual(result["suggestion"], LABELS[choice])

    def test_all_other_catalog_choices_rejected(self):
        for rule, allowed in RULE_OPTIONS.items():
            for choice in set(LABELS) - set(allowed):
                with self.subTest(rule=rule, choice=choice):
                    with self.assertRaisesRegex(RuntimeError, "incompatível"):
                        review(alert(rule), opener=fake_choice(choice))

    def test_reported_critical_alert_regression(self):
        with self.assertRaisesRegex(RuntimeError, "incompatível"):
            review(alert("AUTH_SUCCESS_AFTER_FAILURES"), opener=fake_choice("validar_alerta_protecao"))

    def test_exact_schema_and_data_minimization(self):
        for rule, allowed in RULE_OPTIONS.items():
            with self.subTest(rule=rule):
                f = fake_choice(allowed[0])
                review(alert(rule), opener=f)
                p = json.loads(f.request.data)
                self.assertEqual(p["format"]["properties"]["next_step"]["enum"], list(allowed))
                self.assertFalse(p["format"]["additionalProperties"])
                self.assertEqual(p["format"]["required"], ["next_step"])
                for marker in ("private-data-marker", "account-marker", "asset-marker", "192.0.2.123"):
                    self.assertNotIn(marker, p["prompt"])
                for other in set(LABELS) - set(allowed):
                    self.assertNotIn('"' + other + '"', p["prompt"])

    def test_unknown_rule_no_request(self):
        f = Mock()
        with self.assertRaises(ValueError):
            review({"rule": "unknown"}, opener=f)
        f.open.assert_not_called()

    def test_invalid_severity_no_request(self):
        a = alert("AUTH_BURST")
        a["severity"] = "private-data-marker"
        f = Mock()
        with self.assertRaises(ValueError):
            review(a, opener=f)
        f.open.assert_not_called()

    def test_unknown_event_no_request(self):
        a = alert("AUTH_BURST")
        a["evidence"][0]["event_type"] = "private-data-marker"
        f = Mock()
        with self.assertRaises(ValueError):
            review(a, opener=f)
        f.open.assert_not_called()

    def test_invalid_choice_types(self):
        for value in (None, [], {}, 42, True):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                review(alert("AUTH_BURST"), opener=fake_choice(value))

    def test_duplicate_choice_keys(self):
        f = Fake({"response": '{"next_step":"validar_alerta_protecao","next_step":"revisar_autenticacao"}'})
        with self.assertRaises(RuntimeError):
            review(alert("AUTH_BURST"), opener=f)

    def test_unfinished_response(self):
        f = fake_choice("revisar_autenticacao")
        f.obj["done"] = False
        with self.assertRaises(RuntimeError):
            review(alert("AUTH_BURST"), opener=f)

    def test_timeout(self):
        f = Mock()
        f.open.side_effect = TimeoutError()
        with self.assertRaisesRegex(RuntimeError, "tempo limite"):
            review(alert("AUTH_BURST"), opener=f)

    def test_http_contextual_review_and_fallback_are_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = Store(Path(tmp) / "db")
            st.ingest(demo())
            before = st.detail(2)
            self.assertEqual(before["rule"], "AUTH_SUCCESS_AFTER_FAILURES")
            selected = {"choice": "validar_alerta_protecao"}
            srv = make_server(st, 0, lambda a: review(a, opener=fake_choice(selected["choice"])))
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                def request():
                    req = Request(f"http://127.0.0.1:{srv.server_port}/api/alerts/2/review",
                                  data=b"{}", headers={"Content-Type": "application/json"})
                    with urlopen(req, timeout=5) as res:
                        return json.load(res)
                r = request()
                self.assertEqual(r["mode"], "rules-only")
                self.assertEqual(r["suggestion"], before["guidance"])
                self.assertIn("incompatível", r["warning"])
                self.assertEqual(st.detail(2), before)
                selected["choice"] = "confirmar_legitimidade_sessao"
                r = request()
                self.assertEqual(r["mode"], "generative-local")
                self.assertEqual(r["suggestion"], LABELS[selected["choice"]])
                self.assertEqual(st.detail(2), before)
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join()

if __name__ == "__main__":
    unittest.main()
