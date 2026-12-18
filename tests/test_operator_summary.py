import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import bootstrap


class OperatorSummaryTests(unittest.TestCase):
    def test_receipt_is_rendered_without_private_detail_or_false_success(self):
        value = {'status': 'recovery-required', 'readyForSales': False,
                 'errors': [{'phase': 'cron-restore', 'detail': 'SECRET_FIXTURE'}]}
        for human in (True, False):
            output = io.StringIO()
            def runner(*_):
                return subprocess.CompletedProcess([], 0, json.dumps(value), '')
            with contextlib.redirect_stdout(output), mock.patch.object(bootstrap, 'node_registration_info', return_value=None):
                self.assertEqual(0, bootstrap.run_status(None, runner=runner, human=human))
            if human:
                self.assertIn('pemulihan cron', output.getvalue())
                self.assertIn('Jangan ulangi', output.getvalue())
                self.assertNotIn('SECRET_FIXTURE', output.getvalue())
                self.assertNotIn('[OK]', output.getvalue())
            else:
                self.assertEqual(json.loads(output.getvalue()), value)

    def test_submitted_is_not_activated(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            bootstrap.summary({'status': 'submitted'})
        self.assertIn('aktivasi belum selesai', output.getvalue())
        self.assertNotIn('Integrasi aktif', output.getvalue())

    def test_activated_separates_installation_from_sales_readiness(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            bootstrap.summary({'status': 'activated', 'errors': [], 'readyForSales': False})
        text = output.getvalue()
        self.assertIn('Instalasi VPS: BERHASIL', text)
        self.assertNotIn('[ERROR]', text)
        self.assertIn('tidak diuji oleh installer', text)
        self.assertIn('Penjualan diatur terpisah', text)
