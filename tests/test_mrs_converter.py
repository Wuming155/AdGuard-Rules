"""MRS 规则提取、远程源聚合与转换器测试"""

import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from src.config import Config, PathConfig, RuleConfig
from src.file_handler import FileHandler
from src.main import UpdateStatsStep, WriteMrsRulesStep
from src.mrs_converter import (
    BLACKLIST_MRS_NAME,
    WHITELIST_MRS_NAME,
    MrsConverter,
    extract_blacklist_pattern,
    extract_whitelist_pattern,
)
from src.rule_fetcher import RuleFetcher
from src.rule_resolver import RuleResolver
from src.rule_store import RuleStore
from src.sources_reader import SourcesReader
from src.stats_updater import StatsUpdater


class TestMrsPatternExtraction(unittest.TestCase):
    def test_blacklist_patterns(self) -> None:
        cases = {
            '||Ads.Example.COM^': '+.ads.example.com',
            '0.0.0.0 Sub.Example.com # inline comment': '+.sub.example.com',
            '127.0.0.1 ad.local.test': '+.ad.local.test',
            'pure.example.com': '+.pure.example.com',
            '+.Domain.Example.com': '+.domain.example.com',
            '.sub-only.example.com': '.sub-only.example.com',
            "- '+.yaml.example.com'": '+.yaml.example.com',
            '*.wild.example.com': '*.wild.example.com',
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(expected, extract_blacklist_pattern(line))

    def test_non_domain_blacklist_entries_rejected(self) -> None:
        rejected = [
            '',
            '# comment',
            '! comment',
            '@@||allow.example.com^',
            '||path.example.com/ad.js^',
            '||example.com^$third-party',
            '||example.com^$removeparam=utm',
            'example.com##.ad',
            'https://example.com/ads.js',
            '127.0.0.1 localhost',
            '104.19.192.175 api.cloudflare.com',   # 优选 IP，不是黑名单 hosts
            '108.177.125.188 mtalk.google.com',  # 自定义分组标签，不是 IP
            '0.0.0.0',
            '1.2.3.4',
            'payload:',
        ]
        for line in rejected:
            with self.subTest(line=line):
                self.assertIsNone(extract_blacklist_pattern(line))

    def test_whitelist_patterns(self) -> None:
        self.assertEqual('+.white.example.com',
                         extract_whitelist_pattern('@@||White.Example.com^'))
        self.assertEqual('+.plain.example.com',
                         extract_whitelist_pattern('plain.example.com'))
        self.assertIsNone(extract_whitelist_pattern('@@||a.com/path^'))
        self.assertIsNone(extract_whitelist_pattern('@@||*.example.com^'))


class _FakeResponse:
    def __init__(self, status_code: int = 200, lines: tuple[str, ...] = ()):
        self.status_code = status_code
        self._lines = lines

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_lines(self, chunk_size: int = 8192):
        for line in self._lines:
            yield line.encode('utf-8')


class _FakeSession:
    def __init__(self, response: _FakeResponse):
        self._response = response

    def get(self, url: str, timeout=None, stream: bool = False):
        return self._response

    def close(self) -> None:
        pass


class _MRSListReader:
    def __init__(self, urls: list[str]):
        self._urls = urls

    def read_mrs_sources(self) -> list[str]:
        return self._urls


class TestMrsFetching(unittest.TestCase):
    def test_local_custom_blacklist_feeds_mrs_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            custom = root / 'custom-rules'
            custom.mkdir()
            (custom / 'custom_blocklist.txt').write_text(
                '||ads.example.com^\n||only-third.example^$third-party\n',
                encoding='utf-8',
            )
            (custom / 'custom_whitelist.txt').write_text('white.example.com\n', encoding='utf-8')
            (custom / 'speed.txt').write_text('104.19.1.1 speed.example.com\n', encoding='utf-8')

            store = RuleStore()
            path_cfg = PathConfig(
                custom_rules_dir=str(custom),
                source_cache_dir=str(root / 'cache'),
            )
            fetcher = RuleFetcher(SourcesReader(), RuleResolver(RuleConfig()), store, path_cfg)
            fetcher.read_local_rules()

            self.assertEqual({'+.ads.example.com'}, set(store.get_collection(RuleStore.R_TYPE_MRS_BLOCK)))
            self.assertIn('@@||white.example.com^', store.get_collection(RuleStore.R_TYPE_WHITELIST))

    def test_remote_mrs_sources_and_cache_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            url = 'https://example.com/ads-domainset.txt'
            path_cfg = PathConfig(source_cache_dir=str(root / 'cache'))
            sources = _MRSListReader([url])

            store1 = RuleStore()
            fetcher1 = RuleFetcher(sources, RuleResolver(RuleConfig()), store1, path_cfg)
            ok_session = _FakeSession(_FakeResponse(200, (
                '! comment',
                '0.0.0.0 hosts.example.com',
                '+.suffix.example.com',
                'pure.example.com',
                '||adguard.example.com^',
                '@@||allow.example.com^',
            )))
            with mock.patch.object(RuleFetcher, '_create_session', return_value=ok_session):
                fetcher1.read_mrs_remote_rules()

            patterns1 = set(store1.get_collection(RuleStore.R_TYPE_MRS_BLOCK))
            self.assertEqual({
                '+.hosts.example.com',
                '+.suffix.example.com',
                '+.pure.example.com',
                '+.adguard.example.com',
            }, patterns1)
            # MRS 专用源不应混入普通 Hosts / AdGuard 输出集合
            self.assertEqual(0, store1.get_collection_size(RuleStore.R_TYPE_HOSTS))
            self.assertEqual(0, store1.get_collection_size(RuleStore.R_TYPE_ADGUARD))
            self.assertEqual(0, store1.get_collection_size(RuleStore.R_TYPE_WHITELIST))

            # 下一次运行上游 404，应从缓存恢复同一批 MRS 规则
            store2 = RuleStore()
            fetcher2 = RuleFetcher(sources, RuleResolver(RuleConfig()), store2, path_cfg)
            fail_session = _FakeSession(_FakeResponse(404))
            with mock.patch.object(RuleFetcher, '_create_session', return_value=fail_session):
                fetcher2.read_mrs_remote_rules()

            self.assertEqual(patterns1, set(store2.get_collection(RuleStore.R_TYPE_MRS_BLOCK)))
            self.assertEqual(RuleFetcher.STATUS_CACHE, fetcher2.degraded_sources()[0]['status'])


class _FakeMihomoRunner:
    """模拟官方 mihomo convert-ruleset 的双向行为与 zstd 容器"""

    MAGIC = b'\x28\xb5\x2f\xfdMRS1-FAKE\n'

    def __call__(self, cmd, capture_output=True, text=True, timeout=None, **kwargs):
        if cmd[1:] == ['-v']:
            return types.SimpleNamespace(returncode=0, stdout='Mihomo Meta v1.19.36', stderr='')

        assert cmd[1:3] == ['convert-ruleset', 'domain'], cmd
        fmt, src, dst = cmd[3], Path(cmd[4]), Path(cmd[5])
        if fmt == 'text':
            lines = [l.strip() for l in src.read_text(encoding='utf-8').splitlines() if l.strip()]
            payload = '\n'.join(sorted(set(lines))).encode('utf-8')
            dst.write_bytes(self.MAGIC + payload)
        elif fmt == 'mrs':
            raw = src.read_bytes()
            if not raw.startswith(self.MAGIC):
                return types.SimpleNamespace(returncode=2, stdout='', stderr='invalid MrsMagic bytes')
            dst.write_bytes(raw[len(self.MAGIC):])
        else:
            return types.SimpleNamespace(returncode=2, stdout='', stderr='bad format')
        return types.SimpleNamespace(returncode=0, stdout='', stderr='')


class TestMrsConverterAndStats(unittest.TestCase):
    def test_write_mrs_files_and_readme_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = RuleStore()
            store.add_rule(RuleStore.R_TYPE_MRS_BLOCK, '+.ads.example.com')
            store.add_rule(RuleStore.R_TYPE_MRS_BLOCK, '+.ads.example.com')
            store.add_rule(RuleStore.R_TYPE_MRS_BLOCK, '+.second.example.com')
            store.add_rule(RuleStore.R_TYPE_WHITELIST, '@@||white.example.com^')
            store.add_rule(RuleStore.R_TYPE_ADGUARD, '||ordinary-txt.example.com^')

            converter = MrsConverter(
                dist_dir=str(root / 'dist'),
                mihomo_bin='/fake/mihomo',
            )
            runner = _FakeMihomoRunner()
            with mock.patch('src.mrs_converter.subprocess.run', side_effect=runner):
                stats = converter.write_mrs_files(store)

            stats_by_name = {s['name']: s for s in stats}
            self.assertEqual(2, stats_by_name[BLACKLIST_MRS_NAME]['count'])
            self.assertEqual(1, stats_by_name[WHITELIST_MRS_NAME]['count'])
            self.assertTrue((root / 'dist' / BLACKLIST_MRS_NAME).is_file())
            self.assertTrue((root / 'dist' / WHITELIST_MRS_NAME).is_file())
            self.assertFalse((root / 'dist' / 'mrs_block.txt').exists())
            self.assertFalse((root / 'dist' / f'{BLACKLIST_MRS_NAME}.tmp').exists())

            # 把生成的 .txt 与 .mrs 统计一起写入 README，且保留后面的 MRS 章节
            dist = root / 'dist'
            (dist / 'whitelist.txt').write_text('! header\n@@||white.example.com^\n', encoding='utf-8')
            readme = root / 'README.md'
            readme.write_text(
                '# Test\n\n## 规则统计\n\n旧表格\n\n## Mihomo MRS 二进制规则集\n\n保留我\n',
                encoding='utf-8',
            )
            updater = StatsUpdater(str(readme), 'Wuming155/AdGuard-Rules')
            updater.update_readme([
                {'name': 'whitelist.txt', 'count': 1, 'folder': str(dist)},
                stats_by_name[BLACKLIST_MRS_NAME],
                stats_by_name[WHITELIST_MRS_NAME],
            ])
            content = readme.read_text(encoding='utf-8')
            self.assertIn('| blacklist.mrs |', content)
            self.assertIn('| whitelist.mrs |', content)
            white_row = next(line for line in content.splitlines() if line.startswith('| whitelist.mrs |'))
            self.assertIn('| 1 |', white_row)
            self.assertIn('## Mihomo MRS 二进制规则集', content)
            self.assertIn('保留我', content)
            self.assertNotIn('旧表格', content)

    def test_failed_conversion_preserves_existing_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / 'dist'
            dist.mkdir()
            target = dist / BLACKLIST_MRS_NAME
            target.write_bytes(b'PREVIOUS-GOOD-MRS')

            converter = MrsConverter(dist_dir=str(dist), mihomo_bin='/fake/mihomo')
            with mock.patch.object(converter, '_resolve_binary', return_value='/fake/mihomo'):
                with mock.patch('src.mrs_converter.subprocess.run') as run_mock:
                    run_mock.return_value = types.SimpleNamespace(
                        returncode=2, stdout='', stderr='panic: bad rule',
                    )
                    with self.assertRaises(RuntimeError):
                        converter._write_one({'+.a.example.com'}, target)

            self.assertEqual(b'PREVIOUS-GOOD-MRS', target.read_bytes())
            self.assertFalse(target.with_name(f'{target.name}.tmp').exists())

    def test_update_stats_step_uses_written_mrs_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            readme = root / 'README.md'
            readme.write_text('## 规则统计\n\nold\n', encoding='utf-8')
            cfg = Config()
            cfg.path = type(cfg.path)(dist_dir=str(root / 'dist'), readme_path=str(readme))
            fh = FileHandler(cfg)
            store = RuleStore()
            store.add_rule(RuleStore.R_TYPE_WHITELIST, '@@||white.example.com^')

            mrs_step = WriteMrsRulesStep(None, store)  # type: ignore[arg-type]
            mrs_step.stats = [{
                'name': WHITELIST_MRS_NAME, 'count': 1, 'folder': str(root / 'dist'),
            }]
            UpdateStatsStep(fh, cfg, store, mrs_step).execute()

            text = readme.read_text(encoding='utf-8')
            self.assertIn('whitelist.mrs', text)
            self.assertNotIn('| whitelist.txt |', text)  # 未实际写出的 .txt 不混入统计


if __name__ == '__main__':
    unittest.main()
