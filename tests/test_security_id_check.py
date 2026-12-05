from __future__ import annotations

import io
import json
import unittest
from pathlib import Path

from security_id_check.cli import main
from security_id_check.schema import InputError, Row, parse_csv_text, parse_json_text
from security_id_check.validators import (check_cusip, check_embedded, check_figi, check_isin,
    check_isin_blind_spot, check_rows, check_sedol, load_isin_prefixes)


class SecurityIdTests(unittest.TestCase):
    def test_isin(self) -> None:
        for value in ('US0231351067', 'US0378331005', 'US99A12B3421', 'US99BA123413'):
            self.assertEqual(check_isin(Row('r', isin=value)), [])
        self.assertIn('expected check digit 5 vs found 4', str(check_isin(Row('r', isin='US0378331004'))[0]))
        for value in ('ZZ0231351060', 'us0231351067', 'US0231351067\n', 'US023135106７'):
            self.assertEqual(check_isin(Row('r', isin=value))[0].severity, 'error')
        data = json.loads((Path('security_id_check/data/isin_prefixes.json')).read_text())
        iso, extra = data['iso_3166_1_alpha_2'], data['anna_extra']
        self.assertEqual((len(iso), len(extra), len(load_isin_prefixes())), (249, 6, 255))
        self.assertEqual(iso, sorted(set(iso)))
        self.assertEqual(extra, sorted(set(extra)))
        self.assertTrue(set('BQ CW SX SS AX BL MF TL'.split()) <= load_isin_prefixes())
        self.assertFalse(set('AN UK EU XK ZZ'.split()) & load_isin_prefixes())

    def test_cusip(self) -> None:
        for value in ('023135106', '037833100', '037833AL4', '99A12B342'):
            self.assertEqual(check_cusip(Row('r', cusip=value)), [])
        self.assertIn('expected check digit 0 vs found 1', str(check_cusip(Row('r', cusip='037833101'))[0]))
        for value in ('037833I00', '037833O00', '023135106\n'):
            self.assertEqual(check_cusip(Row('r', cusip=value))[0].severity, 'error')
        for value in ('99A12B*46', '99A12B@45', '99A12B#44'):
            self.assertEqual(check_cusip(Row('r', cusip=value))[0].severity, 'error')
            findings = check_cusip(Row('r', cusip=value), True)
            self.assertEqual([f.severity for f in findings], ['info'])
            self.assertIn('values 36/37/38 not verified against X9.6', str(findings[0]))
        self.assertEqual([f.severity for f in check_cusip(Row('r', cusip='99A12B*47'), True)], ['info', 'error'])

    def test_figi_prefix_modes(self) -> None:
        for value in ('BBG000BLNQ16', 'NRG92C84SB39'):
            self.assertEqual(check_figi(Row('r', figi=value)), [])
        for value in ('GHG000BLNQ18', 'KYG000BLNQ16'):
            self.assertEqual(check_figi(Row('r', figi=value), 'five'), [])
            self.assertEqual(check_figi(Row('r', figi=value), 'seven')[0].severity, 'error')
            self.assertIn('FIGI v1.3 §2.1 vs §6.1.2 conflict', str(check_figi(Row('r', figi=value))[0]))
        for prefix in ('BS', 'BM', 'GG', 'GB', 'VG'):
            for mode in ('five', 'seven', 'report'):
                self.assertEqual(check_figi(Row('r', figi=prefix+'G000BLNQ19'), mode)[0].severity, 'error')
        self.assertEqual([f.severity for f in check_figi(Row('r', figi='GHG000BLNQ19'))], ['warn', 'error'])
        for value in ('ABG000BLNQ16', 'BBG000BLNQ1', 'BBG000BLNQ16\n'):
            self.assertIn('expected 12-char FIGI', str(check_figi(Row('r', figi=value))[0]))

    def test_sedol_guide_examples(self) -> None:
        self.assertEqual(sum(v*w for v,w in zip((11,1,15,3,22,5,9),(1,3,1,7,3,9,1))), 170)
        for value in ('B1F3M59', 'B123456', 'BLF3M59', 'C2F3M55', '0987653'):
            self.assertFalse(any(f.severity == 'error' for f in check_sedol(Row('r', sedol=value))))
        self.assertEqual(check_sedol(Row('r', sedol='C2F3M55')), [])
        self.assertIn('legacy numeric', str(check_sedol(Row('r', sedol='0987653'))[0]))
        self.assertIn('expected check digit 7 vs found 6', str(check_sedol(Row('r', sedol='B1H54P6'))[0]))
        for value in ('A1F3M59', '0B12345', 'B1F3M59\n'):
            self.assertIn('expected 7-char SEDOL', str(check_sedol(Row('r', sedol=value))[0]))

    def test_embedded_cusip_swap(self) -> None:
        for mode, severity in (('cusip', 'error'), ('unknown', 'warn')):
            findings = check_embedded(Row('r', isin='US99BA123413', embeds=mode))
            self.assertEqual(findings[0].severity, severity)
            self.assertIn('expected embedded CUSIP check digit 2 vs found 1 in 99BA12341', str(findings[0]))
        self.assertEqual(check_embedded(Row('r', isin='US99BA123413', embeds='none')), [])
        self.assertIn('expected embedded CUSIP 037833100', str(check_embedded(Row('r', isin='US0231351067', cusip='037833100', embeds='cusip'))[0]))
        self.assertEqual(check_embedded(Row('r', isin='XA0231351064', embeds='cusip')), [])
        self.assertEqual(check_embedded(Row('r', isin='US0378331004', embeds='cusip')), [])

    def test_embedded_sedol(self) -> None:
        self.assertEqual(check_rows([Row('r', isin='GB00C2F3M551', sedol='C2F3M55', embeds='sedol')]), [])
        self.assertEqual(check_embedded(Row('r', isin='GB00B1H54P63', embeds='sedol'))[0].severity, 'error')
        for mode, severity in (('sedol', 'error'), ('unknown', 'warn')):
            findings = check_embedded(Row('r', isin='GB11B1F3M593', sedol='B1F3M59', embeds=mode))
            self.assertEqual([f.severity for f in findings], [severity, severity])
            self.assertIn('prefix 00', str(findings[0]))
            self.assertIn('expected embedded SEDOL 00B1F3M59', str(findings[1]))
        self.assertEqual(check_embedded(Row('r', isin='GB11B1F3M593', embeds='none')), [])

    def test_lookalike_info(self) -> None:
        for value in ('BLF3M59', 'B1F3M59', 'B123456'):
            findings = check_sedol(Row('r', sedol=value))
            self.assertEqual(len(findings), 1)
            self.assertIn('1/B/L/V indistinguishable vs found at position(s) 1,2', str(findings[0]))
        for value in ('C2F3M55', '0987653'):
            self.assertFalse(any('indistinguishable' in str(f) for f in check_sedol(Row('r', sedol=value))))
        findings = check_sedol(Row('r', sedol='0123457'))
        self.assertIn('legacy numeric', str(findings[0]))
        self.assertIn('indistinguishable', str(findings[1]))
        self.assertIn('5-6', str(check_isin_blind_spot(Row('r', isin='US99BA123413'))[0]))
        for value in ('US99AA123406', 'US99A12B3421'):
            self.assertEqual(check_isin_blind_spot(Row('r', isin=value)), [])

    def test_cli_exit_codes(self) -> None:
        cases = [(['samples/clean.json'],0), (['samples/figi_modes.csv'],0), (['--figi-prefixes','five','samples/figi_modes.csv'],0), (['samples/inferred_warns.csv'],0), (['--cusip-specials','samples/cusip_specials.json'],0), (['--help'],0), (['samples/errors.json'],1), (['--figi-prefixes','seven','samples/figi_modes.csv'],1), (['samples/cusip_specials.json'],1), ([],2), (['--figi-prefixes','bogus','samples/clean.json'],2), (['--nope'],2), (['missing.json'],2), (['samples/clean.expected.txt'],2), (['samples/invalid_schema.json'],2)]
        for args, expected in cases:
            with self.subTest(args=args):
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(main(args, out, err), expected)
                if expected == 2:
                    self.assertEqual(out.getvalue(), '')
                    self.assertTrue(err.getvalue().startswith('error: '))
                else:
                    self.assertEqual(err.getvalue(), '')
        for args in (['--cusip-special', 'samples/clean.json'], ['--nope', '--help'], ['--help', '--nope']):
            with self.subTest(args=args):
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(main(args, out, err), 2)
                self.assertEqual(out.getvalue(), '')
                self.assertTrue(err.getvalue().startswith('error: '))

    def test_loader_validation(self) -> None:
        self.assertEqual(parse_json_text('[]'), [])
        self.assertEqual(parse_csv_text('row_id\n'), [])
        self.assertEqual(parse_json_text('[{"row_id":"x"}]'), [Row('x')])
        self.assertEqual(parse_csv_text('row_id,embeds\nx,\n'), [Row('x')])
        bad_json = ('{}', '[1]', '[{"row_id":"x","row_id":"y"}]', '[{"row_id":"x","extra":"a"}]', '[{}]', '[{"row_id":""}]', '[{"row_id":"a b"}]', '[{"row_id":"x"},{"row_id":"x"}]', '[{"row_id":"x","isin":1}]', '[{"row_id":"x","embeds":""}]', '[{"row_id":"x","embeds":"bad"}]')
        bad_csv = ('', '  \n', 'isin\n', 'row_id,row_id\n', 'row_id,isin\nx\n', 'row_id\nx,y\n', 'row_id,extra\nx,a\n', 'row_id\n""\n', 'row_id\na b\n', 'row_id\nx\nx\n', 'row_id,embeds\nx,bad\n')
        for text in bad_json:
            with self.subTest(text=text), self.assertRaises(InputError):
                parse_json_text(text)
        with self.assertRaises(InputError):
            parse_json_text('[{"row_id":"x","isin":' + '9' * 5000 + '}]')
        for text in bad_csv:
            with self.subTest(text=text), self.assertRaises(InputError):
                parse_csv_text(text)
        self.assertEqual(parse_json_text('[{"row_id":"x","isin":"","embeds":null}]')[0].isin, '')
        self.assertIsNone(parse_csv_text('row_id,isin\nx,\n')[0].isin)
