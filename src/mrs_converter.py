"""Mihomo MRS 规则集转换 — 域名规则提取与官方 mihomo convert-ruleset 调用"""

import gzip
import ipaddress
import logging
import os
import platform
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Iterable

import requests

from .rule_processor import RuleProcessor
from .rule_store import RuleStore

logger = logging.getLogger(__name__)

MIHOMO_VERSION = 'v1.19.36'
BLACKLIST_MRS_NAME = 'blacklist.mrs'
WHITELIST_MRS_NAME = 'whitelist.mrs'

_LABEL_RE = re.compile(r'^[a-zA-Z0-9][-a-zA-Z0-9]{0,62}$')


def _valid_domain_base(base: str, allow_wildcard: bool = False) -> bool:
    """校验域名主体：至少两段、非 IP，标签合法，通配符只能独占一个标签。"""
    if not base or base.endswith('.') or '/' in base or any(c.isspace() for c in base):
        return False
    labels = base.split('.')
    if len(labels) < 2:
        return False
    for label in labels:
        if allow_wildcard and label == '*':
            continue
        if not _LABEL_RE.match(label):
            return False
    try:
        ipaddress.ip_address(base)
        return False
    except ValueError:
        return True


def extract_blacklist_pattern(line: str) -> str | None:
    """把一行黑名单源文本转换为 Mihomo domain 规则集文本格式的一行。

    支持：Hosts（仅回环/未指定地址，排除优选 IP 等非拦截条目）、AdGuard ``||domain^``、
    纯域名、以及 ``+.domain`` / ``.domain`` / ``*.domain`` 等 domain-set 写法。
    URL 路径规则、修饰符规则、白名单规则与广告过滤扩展规则不映射为整域规则。
    """
    s = (line or '').strip()
    # 兼容 YAML payload 列表写法（- '+.example.com'）
    if s.startswith('- '):
        s = s[2:].strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()

    if not s or s.startswith(('!', '#', '//', '@@')) or s == 'payload:':
        return None

    domain = RuleProcessor.extract_blocking_domain(s)
    if domain:
        return f'+.{domain}'

    parts = s.split()
    if len(parts) >= 2:
        try:
            ip = ipaddress.ip_address(parts[0])
        except ValueError:
            ip = None
        if ip is not None:
            if ip.is_loopback or ip.is_unspecified:
                host = parts[1].lower()
                if host not in ('localhost', 'localhost.localdomain') and _valid_domain_base(host):
                    return f'+.{host}'
            # IP 前缀行不是回环/未指定拦截 hosts（如优选 IP、重定向 IP），不当作黑名单域名
            return None

    lower = s.lower()
    if lower.startswith('+.'):
        return lower if _valid_domain_base(lower[2:], allow_wildcard=True) else None
    if lower.startswith('.'):
        return lower if _valid_domain_base(lower[1:], allow_wildcard=True) else None
    if '*' in lower:
        return lower if _valid_domain_base(lower, allow_wildcard=True) else None
    if _valid_domain_base(lower):
        # 裸域名在 MRS 中默认覆盖根域及全部子域名（与 AdGuard ||domain^ 语义一致）
        return f'+.{lower}'
    return None


def extract_whitelist_pattern(rule: str) -> str | None:
    """把白名单规则（如 ``@@||domain^``）转换为 MRS domain 文本规则。"""
    domain = RuleProcessor.extract_exception_domain(rule)
    if domain:
        return f'+.{domain}'
    s = rule.strip().lower()
    if _valid_domain_base(s):
        return f'+.{s}'
    return None


class MrsConverter:
    """使用官方 mihomo 二进制把域名规则集合转换为 ``behavior: domain, format: mrs`` 文件。"""

    def __init__(self,
                 dist_dir: str = 'dist',
                 tool_cache_dir: str = 'cache/tools/mihomo',
                 mihomo_bin: str | None = None,
                 timeout: int = 600):
        self._dist_dir = Path(dist_dir)
        self._tool_cache_dir = Path(tool_cache_dir)
        self._explicit_mihomo_bin = mihomo_bin
        self._mihomo_bin: str | None = None
        self._timeout = timeout

    def write_mrs_files(self, store: RuleStore) -> list[dict]:
        """生成黑名单与 Whitelist 对应的 .mrs 文件，返回 README 统计条目。

        黑名单来自 ``mrs_block`` 集合（sources_mrs.txt 远程源 + 自定义黑名单）；
        白名单来自 ``whitelist`` 集合（与 dist/whitelist.txt 同源）。
        空集合不生成文件（mihomo 不支持空规则集）。
        """
        black_patterns = set(store.get_collection(RuleStore.R_TYPE_MRS_BLOCK))
        white_patterns: set[str] = set()
        for rule in store.get_collection(RuleStore.R_TYPE_WHITELIST):
            pattern = extract_whitelist_pattern(rule)
            if pattern:
                white_patterns.add(pattern)
            else:
                logger.info("白名单规则无法映射为整域 MRS 规则，已跳过: %s", rule[:80])

        stats: list[dict] = []
        for file_name, patterns in (
            (BLACKLIST_MRS_NAME, black_patterns),
            (WHITELIST_MRS_NAME, white_patterns),
        ):
            if not patterns:
                logger.warning("%s 对应的规则集合为空，跳过生成 .mrs 文件", file_name)
                continue
            count = self._write_one(patterns, self._dist_dir / file_name)
            stats.append({
                'name': file_name,
                'count': count,
                'folder': str(self._dist_dir),
            })
        return stats

    def _write_one(self, patterns: Iterable[str], target_path: Path) -> int:
        binary = self._resolve_binary()
        self._dist_dir.mkdir(parents=True, exist_ok=True)
        unique_patterns = sorted(set(patterns))

        with tempfile.TemporaryDirectory(prefix='mrs-build-') as tmp_dir:
            tmp = Path(tmp_dir)
            src_txt = tmp / 'source.txt'
            out_mrs = tmp / 'output.mrs'
            dump_txt = tmp / 'dump.txt'

            src_txt.write_text('\n'.join(unique_patterns) + '\n', encoding='utf-8')
            self._run_convert(binary, 'text', src_txt, out_mrs)

            if not out_mrs.is_file() or out_mrs.stat().st_size == 0:
                raise RuntimeError(f"mihomo 转换未生成有效文件: {target_path.name}")

            # 反向导出为文本：既验证 MRS 可被 mihomo 正常读取，也拿到准确规则条数
            self._run_convert(binary, 'mrs', out_mrs, dump_txt)
            count = sum(
                1 for line in dump_txt.read_text(encoding='utf-8').splitlines()
                if line.strip() and not line.lstrip().startswith('#')
            )
            if count == 0:
                raise RuntimeError(f"MRS 反向导出为空，拒绝写入: {target_path.name}")

            # 先复制到目标目录下的临时文件再原子替换，兼容跨磁盘/跨文件系统
            target_tmp = target_path.with_name(f"{target_path.name}.tmp")
            try:
                shutil.copyfile(out_mrs, target_tmp)
                os.replace(target_tmp, target_path)
            finally:
                target_tmp.unlink(missing_ok=True)

        logger.info("已写入 %s，共 %d 条规则（MRS domain）", target_path.name, count)
        return count

    def _run_convert(self, binary: str, fmt: str, source: Path, target: Path) -> None:
        cmd = [binary, 'convert-ruleset', 'domain', fmt, str(source), str(target)]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                encoding='utf-8', errors='replace', timeout=self._timeout,
            )
        except (OSError, subprocess.SubprocessError) as e:
            raise RuntimeError(f"执行 mihomo 转换失败 ({binary}): {e}") from e
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or '').strip()[-2000:]
            raise RuntimeError(f"mihomo 转换失败 (exit {result.returncode}): {detail}")

    def _resolve_binary(self) -> str:
        if self._mihomo_bin:
            return self._mihomo_bin

        env_bin = os.environ.get('MIHOMO_BIN')
        explicit = self._explicit_mihomo_bin or env_bin
        if explicit:
            if self._is_usable_binary(explicit):
                self._mihomo_bin = explicit
                return explicit
            raise RuntimeError(
                f"指定的 mihomo 二进制不可用: {explicit}，请检查路径或 mihomo -v 输出"
            )

        path_bin = shutil.which('mihomo')
        if path_bin and self._is_usable_binary(path_bin):
            self._mihomo_bin = path_bin
            return path_bin

        self._mihomo_bin = str(self._download_mihomo())
        return self._mihomo_bin

    def _download_mihomo(self) -> Path:
        """下载固定版本的官方 mihomo 到缓存目录，供本地与 CI 复用。"""
        system = platform.system().lower()
        machine = platform.machine().lower()
        if machine in ('x86_64', 'amd64'):
            arch = 'amd64-compatible'
        elif machine in ('arm64', 'aarch64'):
            arch = 'arm64'
        else:
            raise RuntimeError(f"不支持的 CPU 架构: {machine}，请手动安装 mihomo 并设置 MIHOMO_BIN")

        if system == 'windows':
            asset = f"mihomo-windows-{arch}-{MIHOMO_VERSION}.zip"
            kind = 'zip'
            exe_name = 'mihomo.exe'
        elif system in ('linux', 'darwin'):
            asset = f"mihomo-{system}-{arch}-{MIHOMO_VERSION}.gz"
            kind = 'gz'
            exe_name = 'mihomo'
        else:
            raise RuntimeError(f"不支持的操作系统: {system}，请手动安装 mihomo 并设置 MIHOMO_BIN")

        target_dir = self._tool_cache_dir / f"mihomo-{MIHOMO_VERSION}-{system}-{arch}"
        target_bin = target_dir / exe_name
        if target_bin.is_file() and self._is_usable_binary(str(target_bin)):
            logger.info("使用缓存的 mihomo: %s", target_bin)
            return target_bin

        target_dir.mkdir(parents=True, exist_ok=True)
        url = (
            f"https://github.com/MetaCubeX/mihomo/releases/download/"
            f"{MIHOMO_VERSION}/{asset}"
        )
        logger.info("下载 mihomo 转换工具: %s", url)

        archive_tmp = target_dir / f"{asset}.download"
        bin_tmp = target_dir / f"{exe_name}.tmp"
        try:
            with requests.get(url, stream=True, timeout=(15, 120)) as resp:
                resp.raise_for_status()
                with open(archive_tmp, 'wb') as fh:
                    for chunk in resp.iter_content(chunk_size=1024 * 256):
                        if chunk:
                            fh.write(chunk)

            with open(archive_tmp, 'rb') as fh, open(bin_tmp, 'wb') as out_fh:
                if kind == 'zip':
                    with zipfile.ZipFile(fh) as zf:
                        members = [
                            n for n in zf.namelist()
                            if n.lower().endswith('.exe') and not n.endswith('/')
                        ]
                        if not members:
                            raise RuntimeError(f"mihomo 压缩包内未找到可执行文件: {asset}")
                        with zf.open(members[0]) as src_fh:
                            shutil.copyfileobj(src_fh, out_fh)
                else:
                    with gzip.GzipFile(fileobj=fh) as gz_fh:
                        shutil.copyfileobj(gz_fh, out_fh)

            bin_tmp.chmod(0o755)
            if not self._is_usable_binary(str(bin_tmp)):
                raise RuntimeError(f"下载的 mihomo 无法运行: {asset}")
            os.replace(bin_tmp, target_bin)
            return target_bin
        except (OSError, requests.RequestException, RuntimeError, zipfile.BadZipFile) as e:
            raise RuntimeError(
                f"下载或解压 mihomo 失败: {url} — {e}。"
                f"可手动安装 mihomo 后设置环境变量 MIHOMO_BIN。"
            ) from e
        finally:
            archive_tmp.unlink(missing_ok=True)
            bin_tmp.unlink(missing_ok=True)

    @staticmethod
    def _is_usable_binary(path: str) -> bool:
        try:
            result = subprocess.run(
                [path, '-v'], capture_output=True, text=True, timeout=30,
            )
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
