"""Qt component tests. Synthetic data only, no access to the running dashboard."""
import os
os.environ['QT_QPA_PLATFORM'] = 'offscreen'

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from datetime import datetime, timezone
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication
from window import Window, NETWORK, WEB
from bridge import Request
from editors import CaseEditor, RuleEditor, WebEditor

APP = QApplication.instance() or QApplication([])
NOW = datetime.now(timezone.utc)
RULE = dict(action='ALLOW', protocol='TCP', destination_port=443, source_ip='ANY',
            source_port=None, destination_ip='ANY', connection_state='ANY')
CASE = dict(id=1, status='OPEN', assigned_to='Analyst', incident_type='TEST',
            source_ip='192.0.2.1', severity='HIGH', updated_at=NOW.isoformat(),
            history=[dict(changed_at=NOW.isoformat(), action='CREATED')])
STATE = dict(stats=dict(total=2, blocked=1, alerts=0), rules=[RULE], cases=[CASE],
             hours=[dict(hour=NOW.isoformat(), total=2, blocked=1)],
             events=[dict(timestamp=NOW.isoformat(), id=i, protocol='TCP', action=action,
                          reason='sample', source_ip='192.0.2.1', destination_ip='192.0.2.2')
                     for i, action in enumerate(('ALLOW','BLOCK'))])
POLICY = dict(allowed_methods=['GET','POST'], blocked_paths=['/private'],
              max_body_bytes=2048, block_seconds=120, window_seconds=60,
              request_limit=60, listen_port=8888, upstream_port=9000)
HTTP = dict(version='saved', policy=POLICY, events=[dict(timestamp=NOW.timestamp(),
            action='BLOCK', category='rate_limit', reason='rate_limit', status=429, method='GET')])


class Desktop(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory()))
        prefs = QSettings(str(self.temp / 'prefs.ini'), QSettings.Format.IniFormat)
        self.enterContext(patch('window.QSettings', return_value=prefs))
        self.enterContext(patch('bridge.requests.Session', side_effect=AssertionError('Network disabled')))
        self.send = self.enterContext(patch('bridge.Bridge.send', return_value=True))
        self.w = Window()
        self.w.timer.stop()
        self.w.show()
        APP.processEvents()
        self.w.receive(NETWORK, 0, STATE, None)
        self.w.receive(WEB, 0, HTTP, None)
        self.addCleanup(self.w.close)

    def test_layout_and_themes(self):
        w = self.w
        w.resize(1060, 720)
        for theme in ['dark','light']:
            if w.dark != (theme=='dark'):
                w.toggle_theme()
            for i in range(5):
                w.navigate(i)
                APP.processEvents()
                self.assertEqual(w.pages.currentIndex(), i)
                self.assertTrue(w.pages.currentWidget().isVisible())
                self.assertFalse(w.grab().isNull())
            self.assertEqual(w.settings.value('theme', 'dark'), theme)

    def test_charts(self):
        for view, total in [(self.w.overview,2), (self.w.waf,1)]:
            for period, expected in [(0,7),(1,24)]:
                view.trend.period.setCurrentIndex(period)
                bins = view.trend.bars.bins
                self.assertEqual(len(bins),expected)
                self.assertEqual(sum(a+b for _,a,b in bins), total)
                self.assertEqual(sum(b for _,a,b in bins), 1)
        self.assertEqual(self.w.overview.ratio.ring.share, .5)

    def test_offline_and_recovery(self):
        w=self.w
        w.receive(NETWORK,0,None,'simulated outage')
        self.assertFalse(w.rules.controls['Add rule'].isEnabled())
        self.assertTrue(w.waf.edit.isEnabled())
        self.assertIn('Stale', w.warning.text())
        w.receive(WEB,0,None,'simulated outage')
        self.assertFalse(w.waf.edit.isEnabled())
        self.assertIn('offline', w.status.text())
        w.receive(NETWORK,0,STATE,None)
        w.receive(WEB,0,HTTP,None)
        self.assertIn('connected',w.status.text())
        self.assertTrue(w.rules.controls['Add rule'].isEnabled())
        self.assertTrue(w.waf.edit.isEnabled())

    def test_filter_and_selection(self):
        w=self.w
        w.log.search.setText('block')
        self.assertEqual(w.log.count.text(),'1 of 2 records')
        w.log.choice.setCurrentText('ALLOW')
        self.assertIn('No matches',w.log.count.text())
        w.cases.table.selectRow(0)
        self.assertTrue(w.cases.review.isEnabled())
        w.cases.search.setText('missing')
        self.assertFalse(w.cases.review.isEnabled())

    def test_rule_data(self):
        form=RuleEditor(self.w,RULE)
        form.fields['protocol'].setCurrentText('ICMP')
        form.accept()
        self.assertIsNone(form.values)
        form.fields['protocol'].setCurrentText('TCP')
        form.accept()
        self.assertEqual(form.values,RULE)

    def test_waf_policy(self):
        form=WebEditor(self.w,POLICY)
        form.fields['blocked_paths'].setPlainText('bad')
        form.accept()
        self.assertIsNone(form.values)
        form.fields['blocked_paths'].setPlainText('/first\n/second')
        form.accept()
        self.assertEqual(form.values['blocked_paths'],['/first','/second'])

    def test_case(self):
        form=CaseEditor(self.w,CASE)
        form.fields['assigned_to'].clear()
        form.accept()
        self.assertIsNone(form.values)
        form.fields['assigned_to'].setText('Team')
        form.fields['status'].setCurrentText('INVESTIGATING')
        form.accept()
        self.assertEqual(form.values['status'],'INVESTIGATING')

    def test_csv(self):
        path=self.temp/'events.csv'
        self.send.reset_mock()
        with patch('window.QFileDialog.getSaveFileName',return_value=(str(path),'csv')):
            self.w.export()
        route,callback=self.send.call_args.args
        self.assertEqual(route,'/report.csv')
        callback(b'id,action\n1,ALLOW\n',None)
        self.assertEqual(path.read_bytes(),b'id,action\n1,ALLOW\n')

    def test_conflict(self):
        with patch('bridge.requests.Session') as factory:
            session=factory.return_value.__enter__.return_value
            session.post.return_value.status_code=409
            with self.assertRaisesRegex(ValueError,'Another edit'):
                Request('/api/rules',dict(previous=[RULE],rules=[RULE])).fetch()
            self.assertFalse(session.post.call_args.kwargs['allow_redirects'])
            self.assertEqual(session.post.call_args.kwargs['headers']['X-PyGuard'],'edit')


if __name__ == '__main__':
    unittest.main(verbosity=2)
