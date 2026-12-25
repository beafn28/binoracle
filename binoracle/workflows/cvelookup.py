"""Consulta de una CVE por identificador y deteccion de 'hueco' de exploit.

Dado un id CVE (p.ej. CVE-2021-3156), binoracle:
1. Descarga la descripcion y el CVSS de la NVD (API publica, solo stdlib urllib).
2. Detecta si ya EXISTE un exploit publico: la NVD etiqueta las referencias con `Exploit` cuando
   apuntan a un PoC/exploit (Exploit-DB, GitHub, PacketStorm...). Si ninguna referencia lleva esa
   etiqueta, se considera un 'hueco' (no consta exploit publico) y binoracle desarrolla uno.
3. Clasifica la vulnerabilidad desde el texto y llama al desarrollador de exploits.

Es best-effort y offline-graceful: sin internet, devuelve lo que se pueda y lo marca. Solo para
investigacion / objetivos autorizados.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
# Base curada de PoCs publicados en GitHub, por CVE (JSON por CVE). Fuente directa de "hay PoC".
GH_POC = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
# Fallback cuando nomi-sec no indexa la CVE (confirmado: nomi-sec y trickest/cve indexan listas
# de PoCs de GitHub distintas, no un superset una de la otra -- ver search_github_poc). Mismo
# patron que usa la herramienta externa CVE2PoC (0liverFlow/CVE2PoC) para esta fuente.
_TRICKEST_CVE_MD = "https://raw.githubusercontent.com/trickest/cve/main/{year}/{cve}.md"
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)


def is_cve_id(text: str) -> Optional[str]:
    """Devuelve el id CVE normalizado (mayusculas) si `text` contiene uno, o None."""
    if not text:
        return None
    m = _CVE_RE.search(text)
    return m.group(0).upper() if m else None


@dataclass
class ExploitRef:
    url: str
    source: str = ""          # exploit-db | github | packetstorm | metasploit | otro
    edb_id: str = ""          # id de Exploit-DB si aplica
    rank: str = ""            # fiabilidad del modulo Metasploit (excellent/great/good/...) si source=="metasploit"


@dataclass
class CVEInfo:
    cve_id: str
    ok: bool = False
    description: str = ""
    cvss_score: Optional[float] = None
    cvss_severity: str = ""
    cvss_vector: str = ""
    published: str = ""
    references: List[dict] = field(default_factory=list)      # {url, tags}
    exploit_refs: List[ExploitRef] = field(default_factory=list)
    has_public_exploit: bool = False
    note: str = ""
    # EPSS — Exploit Prediction Scoring System (FIRST.org)
    epss_score: Optional[float] = None        # 0.0–1.0 probability of exploitation in 30 days
    epss_percentile: Optional[float] = None   # percentile vs all CVEs
    # CISA KEV — Known Exploited Vulnerabilities catalog
    in_cisa_kev: bool = False
    # True cuando la propia NVD marca la CVE como "Rejected" (vulnStatus) -- el CNA la
    # retiro/rechazo y no representa una vulnerabilidad real a investigar.
    rejected: bool = False

    @property
    def is_gap(self) -> bool:
        """True si la consulta fue OK y NO consta exploit publico (hueco a cubrir)."""
        return self.ok and not self.has_public_exploit


def _classify_ref(url: str) -> ExploitRef:
    low = url.lower()
    if "exploit-db.com" in low:
        m = re.search(r"exploits?/(\d+)", low)
        return ExploitRef(url=url, source="exploit-db", edb_id=(m.group(1) if m else ""))
    if "github.com" in low:
        return ExploitRef(url=url, source="github")
    if "packetstorm" in low:
        return ExploitRef(url=url, source="packetstorm")
    return ExploitRef(url=url, source="otro")


_PROLIFIC_POC_OWNERS = [
    "RandomRobbieBF",   # prolific WP CVE PoC author — not always indexed by nomi-sec
    "d0rb",             # another frequent WP PoC contributor
]


def check_well_known_poc_repos(cve_id: str, timeout: float = 5.0) -> List[ExploitRef]:
    """Checks well-known CVE PoC contributor repos directly on GitHub.

    nomi-sec/PoC-in-GitHub only indexes community-submitted entries.
    Prolific PoC authors sometimes publish repos that nomi-sec hasn't
    indexed yet.  This function probes each known owner via a HEAD
    request (no auth needed for public repos).
    """
    cid = (cve_id or "").upper().strip()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cid):
        return []
    refs = []
    for owner in _PROLIFIC_POC_OWNERS:
        url = f"https://github.com/{owner}/{cid}"
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "binoracle/1.0"},
                method="HEAD",
            )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                if r.status == 200:
                    refs.append(ExploitRef(url=url, source="github"))
        except Exception:
            pass
    return refs


def _search_trickest_poc(cid: str, year: str, timeout: float = 6.0) -> List[ExploitRef]:
    """Fallback de search_github_poc: parsea la seccion '#### Github' del markdown por-CVE de
    trickest/cve (lista plana de '- https://github.com/...', sin bbox/markdown anidado -- visto
    en vivo en CVE-2024-1071.md). Solo se llama cuando nomi-sec no tiene la CVE indexada; nunca
    sustituye esa fuente, solo rellena su hueco (confirmado: son indices independientes, no uno
    superset del otro)."""
    url = _TRICKEST_CVE_MD.format(year=year, cve=cid)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "binoracle/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
    except Exception:
        return []
    m = re.search(r"####\s*Github\s*\n((?:[ \t]*[-*].*\n?)*)", text, re.I)
    if not m:
        return []
    refs = []
    for gh_url in re.findall(r"https://github\.com/\S+", m.group(1)):
        gh_url = gh_url.rstrip(").,")
        refs.append(ExploitRef(url=gh_url, source="github"))
    return refs


def search_github_poc(cve_id: str, timeout: float = 6.0) -> List[ExploitRef]:
    """Consulta la base curada de PoCs en GitHub (nomi-sec/PoC-in-GitHub) para la CVE. Devuelve las
    referencias de repos con PoC (vacio si no hay o sin internet). Es una senal directa de exploit
    publico, complementaria a las referencias de la NVD. Si nomi-sec no indexa la CVE, cae a
    trickest/cve (ver _search_trickest_poc) antes de rendirse."""
    cid = (cve_id or "").upper().strip()
    m = re.fullmatch(r"CVE-(\d{4})-\d{4,}", cid)
    if not m:
        return []
    year = m.group(1)
    url = GH_POC.format(year=year, cve=cid)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "binoracle/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return _search_trickest_poc(cid, year, timeout=timeout)
    refs = []
    for item in (data or []):
        html = item.get("html_url") or ""
        if html:
            refs.append(ExploitRef(url=html, source="github"))
    if refs:
        return refs
    return _search_trickest_poc(cid, year, timeout=timeout)


def search_searchsploit(cve_id: str, timeout: float = 8.0) -> List[ExploitRef]:
    """Si `searchsploit` (Exploit-DB local) esta instalado, busca la CVE y devuelve las referencias
    EDB encontradas. Best-effort: si no esta, devuelve vacio (no es un error)."""
    import shutil
    import subprocess
    exe = shutil.which("searchsploit")
    if not exe:
        return []
    cid = (cve_id or "").upper().strip()
    try:
        out = subprocess.run([exe, "--cve", cid, "-j"], capture_output=True, text=True, timeout=timeout)
        data = json.loads(out.stdout or "{}")
    except Exception:
        return []
    refs = []
    for row in (data.get("RESULTS_EXPLOIT") or []):
        edb = str(row.get("EDB-ID") or row.get("Codes") or "")
        path = row.get("Path") or row.get("URL") or ""
        url = f"https://www.exploit-db.com/exploits/{edb}" if edb.isdigit() else path
        refs.append(ExploitRef(url=url, source="exploit-db", edb_id=edb if edb.isdigit() else ""))
    return refs


# Base de metadatos de TODOS los modulos de Metasploit (~11 MB), por-modulo, cada uno con su
# propia lista 'references' (incluye IDs "CVE-YYYY-NNNN" sueltos, sin URL). Cacheada en disco --
# a diferencia de nomi-sec/trickest (un fetch pequeno por CVE), esta es una unica descarga grande
# reutilizada para todas las CVEs de la sesion, de ahi el TTL mas largo (cambia poco dia a dia).
_MSF_DB_URL = ("https://raw.githubusercontent.com/rapid7/metasploit-framework/"
               "master/db/modules_metadata_base.json")
_MSF_CACHE_PATH = os.path.join(os.path.expanduser("~"), ".cache", "binoracle", "metasploit",
                                "modules_metadata_base.json")
_MSF_CACHE_TTL = 86400 * 3  # 3 dias
_MSF_RANK_NAMES = {600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average", 100: "low"}


def _load_metasploit_db(timeout: float = 25.0) -> Optional[dict]:
    """Descarga (o reusa si no ha caducado) db/modules_metadata_base.json del repo oficial de
    Metasploit. Si la red falla, cae a la copia en cache aunque este caducada (mejor una
    respuesta ligeramente vieja que ninguna); devuelve None solo si no hay cache ni red."""
    try:
        if time.time() - os.stat(_MSF_CACHE_PATH).st_mtime <= _MSF_CACHE_TTL:
            with open(_MSF_CACHE_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
    except (OSError, ValueError):
        pass
    try:
        req = urllib.request.Request(_MSF_DB_URL, headers={"User-Agent": "binoracle/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        try:
            with open(_MSF_CACHE_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
    try:
        os.makedirs(os.path.dirname(_MSF_CACHE_PATH), exist_ok=True)
        with open(_MSF_CACHE_PATH, "wb") as f:
            f.write(raw)
    except OSError:
        pass
    return data


def search_metasploit_module(cve_id: str, timeout: float = 25.0) -> List[ExploitRef]:
    """Busca un modulo de Metasploit (exploit o auxiliary) cuya metadata referencie esta CVE
    directamente. Senal independiente y fuerte de exploit publico explotable sin desarrollo
    propio (a diferencia de nomi-sec/trickest, que indexan repos de PoC sueltos de calidad
    variable): si Metasploit mismo trae un modulo, casi siempre es confiable y mantenido. Incluye
    el 'rank' oficial del modulo (confiabilidad declarada por el propio proyecto Metasploit --
    ver https://docs.metasploit.com/docs/using-metasploit/intermediate/exploit-ranking.html).
    Best-effort: lista vacia si no hay modulo, no hay red, o el id no es una CVE valida."""
    cid = (cve_id or "").upper().strip()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cid):
        return []
    db = _load_metasploit_db(timeout=timeout)
    if not db:
        return []
    for meta in db.values():
        if not isinstance(meta, dict):
            continue
        for reference in (meta.get("references") or []):
            if str(reference).upper() == cid:
                fullname = (meta.get("fullname") or "").lstrip("/")
                if not fullname:
                    continue
                rank = _MSF_RANK_NAMES.get(meta.get("rank"), "manual")
                url = f"https://github.com/rapid7/metasploit-framework/blob/master/modules/{fullname}.rb"
                return [ExploitRef(url=url, source="metasploit", rank=rank)]
    return []


_NVD_CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "binoracle", "nvd")
_NVD_CACHE_TTL = 86400 * 7   # 7 días — suficiente para runs repetidos, no tan largo que quede obsoleto


def _nvd_cache_path(cve_id: str) -> str:
    return os.path.join(_NVD_CACHE_DIR, f"{cve_id}.json")


def _nvd_cache_load(cve_id: str) -> Optional[dict]:
    """Devuelve la respuesta NVD cacheada si existe y no ha expirado, o None."""
    path = _nvd_cache_path(cve_id)
    try:
        stat = os.stat(path)
        if time.time() - stat.st_mtime > _NVD_CACHE_TTL:
            return None
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _nvd_cache_save(cve_id: str, data: dict) -> None:
    try:
        os.makedirs(_NVD_CACHE_DIR, exist_ok=True)
        with open(_nvd_cache_path(cve_id), "w", encoding="utf-8") as f:
            json.dump(data, f)
    except OSError:
        pass


_EPSS_CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "binoracle", "epss")
_EPSS_CACHE_TTL = 86400          # 24 h
_CISA_KEV_CACHE = os.path.join(os.path.expanduser("~"), ".cache", "binoracle", "cisa_kev.json")
_CISA_KEV_TTL  = 86400 * 0.25   # 6 h


def _fetch_epss(cve_id: str, timeout: float = 10.0) -> Optional[dict]:
    """Return EPSS data for `cve_id` from FIRST.org, with 24-h disk cache.

    Returns dict(epss, percentile, date) or None on any network/parse error.
    EPSS (Exploit Prediction Scoring System) gives the probability that the
    CVE will be exploited in the wild in the next 30 days (0.0–1.0).
    """
    cid = (cve_id or "").upper().strip()
    cache_path = os.path.join(_EPSS_CACHE_DIR, f"{cid}.json")
    # disk cache
    try:
        st = os.stat(cache_path)
        if time.time() - st.st_mtime < _EPSS_CACHE_TTL:
            with open(cache_path, "r", encoding="utf-8") as fh:
                return json.load(fh)
    except (OSError, ValueError):
        pass
    try:
        url = f"https://api.first.org/data/v1/epss?cve={cid}"
        req = urllib.request.Request(url, headers={"User-Agent": "binoracle/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = json.loads(r.read().decode("utf-8", "replace"))
        data_list = raw.get("data") or []
        if not data_list:
            return None
        item = data_list[0]
        result = {
            "epss":       float(item.get("epss", 0)),
            "percentile": float(item.get("percentile", 0)),
            "date":       item.get("date", ""),
        }
        # save to cache
        try:
            os.makedirs(_EPSS_CACHE_DIR, exist_ok=True)
            with open(cache_path, "w", encoding="utf-8") as fh:
                json.dump(result, fh)
        except OSError:
            pass
        return result
    except Exception:
        return None


def _fetch_cisa_kev(timeout: float = 15.0) -> set:
    """Return the set of CVE IDs in the CISA Known Exploited Vulnerabilities catalog.

    Caches the full catalog locally for 6 hours. Returns empty set on any error.
    KEV inclusion means active, real-world exploitation has been confirmed by CISA.
    """
    try:
        st = os.stat(_CISA_KEV_CACHE)
        if time.time() - st.st_mtime < _CISA_KEV_TTL:
            with open(_CISA_KEV_CACHE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return {v.get("cveID", "") for v in (data.get("vulnerabilities") or [])}
    except (OSError, ValueError):
        pass
    try:
        url = ("https://www.cisa.gov/sites/default/files/feeds/"
               "known_exploited_vulnerabilities.json")
        req = urllib.request.Request(url, headers={"User-Agent": "binoracle/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        try:
            os.makedirs(os.path.dirname(_CISA_KEV_CACHE), exist_ok=True)
            with open(_CISA_KEV_CACHE, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
        except OSError:
            pass
        return {v.get("cveID", "") for v in (data.get("vulnerabilities") or [])}
    except Exception:
        return set()


def risk_label(info: "CVEInfo") -> str:
    """Combine CVSS + EPSS + CISA KEV into a single triage risk label.

    Labels (most severe first):
      CRITICAL-WEAPONIZED — in CISA KEV (confirmed active exploitation)
      CRITICAL            — CVSS >= 9.0 or (CVSS >= 7 and EPSS >= 0.5)
      HIGH                — CVSS >= 7.0 or EPSS >= 0.2
      MEDIUM              — CVSS >= 4.0
      LOW                 — everything else
    """
    if info.in_cisa_kev:
        return "CRITICAL-WEAPONIZED"
    cvss = info.cvss_score or 0.0
    epss = info.epss_score or 0.0
    if cvss >= 9.0 or (cvss >= 7.0 and epss >= 0.5):
        return "CRITICAL"
    if cvss >= 7.0 or epss >= 0.2:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def _pick_cvss_metric(entries: List[dict]) -> dict:
    """Prefer the NVD-asserted 'Primary' entry among several CVSS metrics of the same version.
    NVD lets more than one source (the CNA, a third party like Snyk, and NVD itself) score the
    same CVE under the same CVSS version -- only the one tagged type=='Primary' is NVD's own
    canonical call. Blindly taking entries[0] can silently grab a Secondary source's score
    instead, which may disagree sharply with NVD's real assessment."""
    if not entries:
        return {}
    return next((e for e in entries if e.get("type") == "Primary"), entries[0])


def extract_cvss_from_nvd_metrics(metrics: dict) -> Tuple[Optional[float], str, str]:
    """Best-effort (score, severity, vector) from an NVD ``cve.metrics`` object.

    Prefers the highest v3.x score among NVD's Primary entries (CVSS 4.0 tends to score the
    SAME vulnerability lower than 3.1 for the same impact, which would wrongly let a min-CVSS
    filter discard a genuinely critical CVE), only falling back to v4.0 when no v3.x metric
    exists at all. Within each version, prefers the Primary entry over a Secondary one -- seen
    live for CVE-2025-13030: cvssMetricV40 Secondary=2.0 LOW, cvssMetricV31 Secondary=7.1 HIGH,
    cvssMetricV31 Primary=9.8 CRITICAL. Taking metrics[key][0] without checking ``type`` landed
    on the Secondary 2.0/7.1 figures for different callers in this codebase; only the Primary
    9.8 is NVD's real call, and it is what made this CVE match a ``cvssV3Severity=CRITICAL``
    server-side filter in the first place.
    """
    best_score: float = 0.0
    best_sev: str = ""
    best_vec: str = ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        chosen = _pick_cvss_metric(entries)
        data = chosen.get("cvssData", {})
        sc = data.get("baseScore") or 0.0
        if sc > best_score:
            best_score = sc
            best_sev = data.get("baseSeverity") or chosen.get("baseSeverity") or ""
            best_vec = data.get("vectorString", "")
    if best_score == 0.0 and metrics.get("cvssMetricV40"):
        chosen = _pick_cvss_metric(metrics["cvssMetricV40"])
        data = chosen.get("cvssData", {})
        best_score = data.get("baseScore") or 0.0
        best_sev = (data.get("baseSeverity") or chosen.get("baseSeverity") or
                   data.get("cvssV4Severity") or chosen.get("cvssV4Severity") or "")
        best_vec = data.get("vectorString", "")
    return (best_score if best_score > 0.0 else None), best_sev, best_vec


def fetch_cve(cve_id: str, timeout: float = 20.0, enrich: bool = True) -> CVEInfo:
    """Descarga la CVE de la NVD y, si `enrich`, cruza con PoCs de GitHub + Exploit-DB (searchsploit)
    para una deteccion de exploit publico mas completa. No lanza: ante error de red -> ok=False.

    Las respuestas NVD se cachean en ~/.cache/binoracle/nvd/ durante 7 dias para evitar el
    rate-limit publico (5 req/30s) en runs repetidos de la misma CVE -- confirmado en vivo con
    503 en la segunda ejecucion de CVE-2025-27610 inmediatamente despues de la primera."""
    cid = (cve_id or "").upper().strip()
    info = CVEInfo(cve_id=cid)
    if not _CVE_RE.fullmatch(cid):
        info.note = "identificador CVE no valido (formato CVE-AAAA-NNNN)"
        return info
    # Caché de disco: evita repetir la llamada NVD en runs de la misma sesion/dia
    _data = _nvd_cache_load(cid)
    # Reintentos con backoff para errores transitorios (503 rate-limit NVD, 429, 500).
    # Confirmado en vivo: NVD devuelve 503 en picos de carga y en CVEs muy recientes que aun
    # no estan indexados -- sin reintentos, un 503 puntual hace que el LLM trabaje sin datos
    # y el informe final queda casi vacio. Con 2 reintentos (1s + 2s) se recupera en la practica.
    _last_exc: Optional[Exception] = None
    if _data is None:
        for _attempt in range(3):
            try:
                req = urllib.request.Request(NVD_API + cid, headers={"User-Agent": "binoracle/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    _data = json.loads(r.read().decode("utf-8", "replace"))
                _nvd_cache_save(cid, _data)
                _last_exc = None
                break
            except urllib.error.HTTPError as e:
                _last_exc = e
                if e.code in (429, 500, 503) and _attempt < 2:
                    time.sleep(2 ** _attempt)
                    continue
                info.note = f"no se pudo consultar la NVD (sin internet o rate-limit): {e}"
                return info
            except Exception as e:
                info.note = f"no se pudo consultar la NVD (sin internet o rate-limit): {e}"
                return info
    if _last_exc is not None or _data is None:
        info.note = (f"no se pudo consultar la NVD (sin internet o rate-limit): {_last_exc}")
        return info
    data = _data
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        info.note = "la NVD no devolvio datos para esa CVE"
        # Intento fallback: buscar PoC en GitHub/nomi-sec aunque NVD no tenga la CVE aún.
        # Cubre CVEs recientes (< 7 días) que tienen PoC público pero NVD aún no los indexó.
        if enrich:
            seen_fb: set = set()
            for r in search_github_poc(cid) + check_well_known_poc_repos(cid) + search_searchsploit(cid) + search_metasploit_module(cid):
                if r.url and r.url not in seen_fb:
                    seen_fb.add(r.url)
                    info.exploit_refs.append(r)
                    info.has_public_exploit = True
            if info.has_public_exploit:
                # Descripción mínima para que el LLM pueda trabajar
                info.description = f"{cid}: vulnerabilidad con exploit público (NVD pendiente de indexar)"
                info.ok = True
                info.note = ""
                return info
        return info
    cve = vulns[0].get("cve", {})
    # descripcion (ingles)
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            info.description = (d.get("value") or "").strip()
            break
    info.published = (cve.get("published") or "")[:10]
    # CVE rechazada/retirada por su CNA (NVD vulnStatus="Rejected"): NO es una vulnerabilidad
    # real. NVD sigue devolviendo una "description" no vacia para estos casos (el texto
    # suele empezar por "Rejected reason: ..."), lo que hacia info.ok=True aguas abajo y
    # disparaba la investigacion dinamica completa (hipotesis LLM + build de lab Docker +
    # sondeo web, minutos de trabajo) contra un CVE ID que la propia NVD dice que no existe.
    # Se detecta por el campo oficial vulnStatus (no por texto/heuristica) y se trata igual
    # que "sin datos" en vez de como un hueco investigable -- se aplica a toda CVE rechazada,
    # sin lista hardcodeada de IDs.
    if (cve.get("vulnStatus") or "").strip().lower() == "rejected":
        info.rejected = True
        info.ok = False
        info.description = ""
        info.note = ("la CVE fue rechazada/retirada por su CNA (NVD vulnStatus=Rejected) -- "
                     "no representa una vulnerabilidad real, no se investiga")
        return info
    # CVSS — ver extract_cvss_from_nvd_metrics() para por que no basta con tomar
    # metrics[key][0]: la version v4.0 suele puntuar mas bajo que v3.1 para la misma vuln, y
    # dentro de una misma version puede haber una entrada Secondary (de un tercero) por delante
    # de la Primary real de NVD.
    _best_score, _best_sev, _best_vec = extract_cvss_from_nvd_metrics(cve.get("metrics", {}))
    if _best_score is not None:
        info.cvss_score = _best_score
        info.cvss_severity = _best_sev
        info.cvss_vector = _best_vec
    # referencias + deteccion de exploit publico (1) por las etiquetas de la NVD
    for ref in cve.get("references", []):
        url = ref.get("url", "")
        tags = ref.get("tags", []) or []
        info.references.append({"url": url, "tags": tags})
        if "Exploit" in tags:
            info.has_public_exploit = True
            info.exploit_refs.append(_classify_ref(url))
    # (2) crawling complementario: PoCs en GitHub (nomi-sec) + Exploit-DB (searchsploit si esta)
    if enrich:
        seen = {r.url for r in info.exploit_refs}
        for r in (search_github_poc(cid) + check_well_known_poc_repos(cid) + search_searchsploit(cid) + search_metasploit_module(cid)):
            if r.url and r.url not in seen:
                seen.add(r.url)
                info.exploit_refs.append(r)
                info.has_public_exploit = True
        # Patch intelligence: fetch fix commits and affected ranges from NVD refs + OSV
        try:
            from .patch_intel import fetch_patch_intel
            _patch = fetch_patch_intel(
                cid,
                nvd_refs=[{"url": ref.get("url", "")} for ref in info.references],
                nvd_published=info.published,
            )
            if _patch.ok:
                info.references.append({"url": "patch_intel", "patch_intel": {
                    "fix_commits": [{"repo": fc.repo, "sha": fc.sha, "url": fc.url,
                                     "files": fc.files[:10], "message": fc.message[:200]}
                                    for fc in _patch.fix_commits],
                    "patched_versions": _patch.patched_versions[:10],
                    "affected_ranges": _patch.affected_ranges[:10],
                    "timeline": _patch.timeline[:10],
                    "sources": _patch.sources,
                }})
        except Exception:
            pass
        # EPSS — probability of exploitation in next 30 days
        epss_data = _fetch_epss(cid)
        if epss_data:
            info.epss_score = epss_data.get("epss")
            info.epss_percentile = epss_data.get("percentile")
        # CISA KEV — confirmed active exploitation in the wild
        kev_cves = _fetch_cisa_kev()
        if cid in kev_cves:
            info.in_cisa_kev = True
            info.has_public_exploit = True  # KEV = real-world exploitation confirmed
    info.ok = bool(info.description)
    if not info.ok and not info.note:
        info.note = "la NVD no incluyo descripcion para esa CVE"
    return info


def fetch_source_repo_from_advisory(
        cve_id: str, description: str = "", timeout: float = 12.0) -> Optional[str]:
    """Consulta OSV.dev y devuelve la URL del repositorio de código fuente del proyecto
    afectado, si el advisory la incluye en affected[].ranges[].repo.
    No usa ninguna tabla hardcodeada — saca el repo directamente del advisory.
    Devuelve None si no se encuentra o hay error de red.

    Bug real confirmado en vivo (CVE-2022-22965, Spring4Shell): el advisory real de OSV
    lista DOS repos distintos con 'repo' en affected[].ranges[] -- 'graalvm/graalvm-ce-
    builds' PRIMERO (GraalVM tambien resulta afectado, probablemente como consumidor
    corriente abajo) y 'spring-projects/spring-framework' (el proyecto real cuyo codigo
    tiene el bug) DESPUES. Tomar sin mas el primero de la lista (el comportamiento de
    antes) devolvia GraalVM -- un proyecto COMPLETAMENTE distinto, sin ninguna relacion
    con el bug real -- y el motor acababa clonando/intentando resolver tags de GraalVM
    para un CVE de Spring. Con mas de un candidato, se prefiere el que su org/nombre de
    repo aparezca en la descripcion REAL del CVE ya dada (aqui: "Spring MVC"/"Spring
    WebFlux"/"Spring Boot" mencionados varias veces, "graalvm" ninguna) -- mismo
    principio de grounding ya usado para `package` en _pkg_name_grounded_in_text, nunca
    una tabla hardcodeada de que' repo es "el correcto" para cada CVE."""
    cid = (cve_id or "").upper().strip()
    url = f"https://api.osv.dev/v1/vulns/{cid}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "binoracle/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None
    # OSV: affected[].ranges[].repo → URL del repositorio (ej. https://github.com/strapi/strapi)
    _candidates: List[str] = []
    _seen_repos: set = set()
    for affected in data.get("affected", []):
        for rng in affected.get("ranges", []):
            repo = (rng.get("repo") or "").strip()
            if repo and repo.startswith("https://") and repo not in _seen_repos:
                _seen_repos.add(repo)
                _candidates.append(repo)
    if _candidates:
        if len(_candidates) == 1 or not description:
            return _candidates[0]
        _desc_low = description.lower()

        def _repo_grounding_score(repo_url: str) -> int:
            # Org/nombre de repo reales casi siempre son kebab-case/snake_case multi-
            # palabra ("spring-projects", "spring-framework") -- buscar el literal
            # COMPLETO como substring (confirmado real: "spring-projects" NUNCA aparece
            # asi en la prosa de una descripcion de CVE, solo "Spring" a secas) no
            # encuentra nada; se parte en palabras individuales (>=3 letras, para no
            # contar ruido tipo "io"/"js" sueltos) y se cuenta cuantas aparecen.
            _parts = repo_url.rstrip("/").split("/")
            _org = _parts[-2].lower() if len(_parts) >= 2 else ""
            _name = _parts[-1].lower() if _parts else ""
            _words = set(re.findall(r'[a-z0-9]+', f"{_org} {_name}"))
            return sum(1 for _w in _words
                      if len(_w) >= 3 and re.search(r'\b' + re.escape(_w) + r'\b', _desc_low))
        _scored = sorted(_candidates, key=_repo_grounding_score, reverse=True)
        if _repo_grounding_score(_scored[0]) > _repo_grounding_score(_candidates[0]):
            return _scored[0]
        return _candidates[0]
    # Fallback: buscar en referencias una URL de GitHub que sea un repo raiz (no issue/commit/PR)
    _GH_REPO_RE = re.compile(
        r'^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/(?:security/advisories|releases|tags|tree|blob).*)?$'
    )
    _ADVISORY_RE = re.compile(r'GHSA-', re.IGNORECASE)
    for ref in data.get("references", []):
        ref_url = (ref.get("url") or "").strip()
        if not ref_url or _ADVISORY_RE.search(ref_url):
            continue
        m = _GH_REPO_RE.match(ref_url)
        if m:
            return f"https://github.com/{m.group(1)}"
    return None


def render_cve_info(info: CVEInfo, lang: str = "es") -> str:
    """Resumen en markdown de la consulta CVE + estado de exploit publico (Exploit-DB)."""
    es = lang == "es"
    if not info.ok:
        return (f"### {info.cve_id}\n\n" +
                (info.note or ("No se pudo obtener informacion." if es else "Could not fetch info.")))
    out = [f"### {info.cve_id}" + (f"  (CVSS {info.cvss_score} {info.cvss_severity})"
                                   if info.cvss_score is not None else "")]
    if info.published:
        out.append(("Publicada: " if es else "Published: ") + info.published)
    out.append("\n" + info.description)
    if info.has_public_exploit:
        counts: dict = {}
        for r in info.exploit_refs:
            counts[r.source] = counts.get(r.source, 0) + 1
        srcs = ", ".join(f"{k}: {v}" for k, v in counts.items()) or "referencias"
        out.append("\n**" + ("Exploit publico: SI consta" if es else "Public exploit: YES") +
                   f"** ({srcs}). " +
                   ("No es un hueco: revisa el PoC existente antes de desarrollar." if es else
                    "Not a gap: review the existing PoC before developing."))
        for r in info.exploit_refs[:8]:
            tag = f"EDB-{r.edb_id}" if r.edb_id else r.source
            out.append(f"- [{tag}] {r.url}")
        if len(info.exploit_refs) > 8:
            out.append(("...y %d mas" % (len(info.exploit_refs) - 8)) if es else
                       ("...and %d more" % (len(info.exploit_refs) - 8)))
    else:
        out.append("\n**" + ("Exploit publico: NO consta (NVD + GitHub + Exploit-DB) -> posible hueco"
                             if es else
                             "Public exploit: NONE (NVD + GitHub + Exploit-DB) -> possible gap") + "**. " +
                   ("binoracle desarrolla una aproximacion abajo." if es else
                    "binoracle develops an approximation below."))
    return "\n".join(out)


def lookup_and_develop(cve_id: str, config=None, lang: str = "es", verify: bool = False,
                       binary: str = ""):
    """Consulta la CVE, decide si es un hueco (sin exploit publico) y desarrolla el exploit para su
    clase. Devuelve (CVEInfo, ExploitPlan). Si hay binario, concreta+verifica; si no, plantilla."""
    from .cveplan import plan, plan_for_binary
    import os
    info = fetch_cve(cve_id)
    desc = info.description or cve_id
    if binary and os.path.exists(binary):
        pl = plan_for_binary(binary, text=desc, cve=info.cve_id, lang=lang, verify=verify)
    else:
        pl = plan(desc, {}, cve=info.cve_id, lang=lang)
    return info, pl


# ─── NVD scope search ─────────────────────────────────────────────────────────

NVD_SEARCH_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_SCOPE_PRESETS: dict = {
    # Technology scopes → NVD keyword hints that reliably narrow results
    "wordpress-plugin":  ["wordpress plugin"],
    "wordpress":         ["wordpress"],
    "python-flask":      ["flask python", "flask"],
    "python-django":     ["django"],
    "python":            ["python"],
    "nodejs":            ["node.js", "nodejs", "npm"],
    "php":               ["php"],
    "java-spring":       ["spring boot", "spring framework"],
    "ruby-rails":        ["ruby on rails", "rails"],
    "apache":            ["apache httpd", "apache http server"],
    "nginx":             ["nginx"],
    "docker":            ["docker"],
    "kubernetes":        ["kubernetes"],
    "linux-kernel":      ["linux kernel"],
}


@dataclass
class NvdSearchResult:
    """One CVE entry returned by search_nvd_by_scope()."""
    cve_id:            str
    cvss_score:        Optional[float]
    cvss_severity:     str
    published:         str            # ISO date YYYY-MM-DD
    description:       str
    has_public_exploit: bool
    exploit_refs:      List[ExploitRef] = field(default_factory=list)
    keyword_matched:   str = ""


def search_nvd_by_scope(
    scope: str,
    min_cvss:          float    = 7.0,
    max_results:       int      = 50,
    days_back:         int      = 180,
    require_exploit:   bool     = False,
    severity_filter:   str      = "",   # "CRITICAL" | "HIGH" | "" (all)
    custom_keywords:   Optional[List[str]] = None,
    timeout:           float    = 20.0,
    enrich:            bool     = True,
    on_warning:        Optional[Callable[[str], None]] = None,
) -> List[NvdSearchResult]:
    """Query NVD's keyword search API and return high-signal CVE candidates for autonomous
    exploit research. Rate-aware: sleeps between keyword pages, respects NVD's 5 req/30s limit.

    Args:
        scope:           Technology scope (key in _SCOPE_PRESETS) or a free-form keyword.
        min_cvss:        Minimum CVSS base score to include.
        max_results:     Hard cap on returned CVEs (NVD cap: 2000 per page).
        days_back:       Search window in days from today backward.
        require_exploit: If True, only return CVEs with a confirmed public PoC.
        severity_filter: NVD severity string to pass as cvssV3Severity filter ("CRITICAL", "HIGH").
        custom_keywords: Override the scope preset with these exact keywords (tried in order).
        timeout:         HTTP timeout per request.
        enrich:          Cross-check GitHub PoC database for each result.
    """
    from datetime import datetime, timedelta, timezone

    keywords  = custom_keywords or _SCOPE_PRESETS.get(scope, [scope])
    now       = datetime.now(timezone.utc)
    cutoff_dt = now - timedelta(days=days_back)
    cutoff_str = cutoff_dt.strftime("%Y-%m-%d")   # for client-side date filter

    seen_ids: set = set()
    results:  List[NvdSearchResult] = []

    for kw in keywords:
        if len(results) >= max_results:
            break
        # NVD 2.0 API does NOT support keywordSearch + pubDate range + severity
        # simultaneously — combining all three returns 404.  Fetch up to 2000
        # results per keyword (paginating in batches of 100) and apply date and
        # CVSS score filters client-side.  Results are sorted by CVE ID (oldest
        # first), so we reverse-paginate: fetch the LAST pages first.
        #
        # severity_filter is applied CLIENT-SIDE below (via extract_cvss_from_nvd_metrics),
        # never as NVD's own `cvssV3Severity` query param. Bug real confirmado en vivo
        # (scope='grafana', autodiscover de hoy): `cvssV3Severity=CRITICAL` en el lado del
        # servidor de NVD solo mira la metrica v3.x marcada "Primary" -- un CVE con v3.1
        # Secondary=9.8 CRITICAL (p.ej. CVE-2026-63087, cuyo v3.1 viene de un tercero/CNA, no
        # aun evaluado por NVD) queda FUERA del resultado aunque sea genuinamente CRITICAL. Se
        # confirmaron 6 CVEs CRITICAL reales (CVSS 9.1-9.8, publicados en los ultimos 365 dias)
        # para 'grafana' con una consulta NVD directa SIN este parametro; con el parametro
        # puesto, NVD devuelve 0 de ellos. Mismo bug de fondo (Primary vs Secondary) que el ya
        # arreglado en extract_cvss_from_nvd_metrics() (48cf9a6d), pero esta vez en el FILTRO
        # del lado del servidor, no en la extraccion -- por eso el fix de extraccion por si solo
        # no lo cubria: nunca llega a ver estos CVEs porque NVD los descarta antes de devolverlos.
        base_params = [f"keywordSearch={urllib.parse.quote(kw)}"]

        # Probe first page to get totalResults, then jump to the last pages.
        # NVD's unauthenticated rate limit (5 req/30s) is easy to trip right after a prior
        # scope's search in the same process (e.g. two autodiscover runs back-to-back) -- a
        # single transient failure here used to silently return 0 candidates for the whole
        # scope, indistinguishable from "genuinely no CVEs match". Retry once after a real
        # rate-limit cooldown before giving up, and surface the failure via on_warning instead
        # of swallowing it outright.
        total_results = 0
        all_items: List[dict] = []
        probe_error: Optional[Exception] = None
        for _attempt in range(2):
            try:
                probe_url = (NVD_SEARCH_API + "?" +
                             "&".join(base_params + ["resultsPerPage=1"]))
                req = urllib.request.Request(probe_url,
                                             headers={"User-Agent": "binoracle/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    probe_data = json.loads(r.read().decode("utf-8", "replace"))
                total_results = int(probe_data.get("totalResults") or 0)
                probe_error = None
                break
            except Exception as e:
                probe_error = e
                if _attempt == 0:
                    time.sleep(7.0)   # outlast NVD's 30s/5-req window before the single retry
        if probe_error is not None:
            if on_warning:
                on_warning(f"[nvd] keyword={kw!r} fallo la busqueda tras 2 intentos: "
                          f"{type(probe_error).__name__}: {probe_error}")
            continue

        # Reverse-paginate: last page first (most recently assigned CVE IDs).
        # Cap at 500 candidates to avoid overloading the API.
        _page_size = 100
        _max_items = min(total_results, 500)
        _start_indices = list(range(
            max(0, total_results - _page_size),  # start from last page
            max(0, total_results - _max_items) - 1,
            -_page_size,
        ))

        for start_idx in _start_indices:
            if len(all_items) >= _max_items:
                break
            page_params = base_params + [
                f"resultsPerPage={_page_size}",
                f"startIndex={start_idx}",
            ]
            try:
                page_url = NVD_SEARCH_API + "?" + "&".join(page_params)
                req = urllib.request.Request(page_url,
                                             headers={"User-Agent": "binoracle/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    page_data = json.loads(r.read().decode("utf-8", "replace"))
                # Reverse so newest CVE IDs come first
                page_items = list(reversed(page_data.get("vulnerabilities") or []))
                all_items.extend(page_items)
            except Exception:
                break
            time.sleep(0.4)   # NVD rate limit: 5 req/30s

        for item in all_items:
            cve = item.get("cve", {})
            cid = cve.get("id", "")
            if not cid or cid in seen_ids:
                continue
            seen_ids.add(cid)

            # Description
            desc = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = (d.get("value") or "").strip()
                    break

            # CVSS — ver extract_cvss_from_nvd_metrics(). Bug real 2026-12-13: esta funcion
            # tomaba metrics["cvssMetricV40"][0] a ciegas antes que ningun v3.x, y dentro de
            # cada version tomaba el indice 0 sin mirar si era Primary o Secondary -- para
            # CVE-2025-13030 eso devolvia 2.0 LOW (v4.0 Secondary) cuando el score real de NVD
            # (v3.1 Primary) es 9.8 CRITICAL, descartandolo en silencio del scope 'python-django'.
            score, severity, _ = extract_cvss_from_nvd_metrics(cve.get("metrics", {}))
            severity = (severity or "").upper()

            if score is not None and score < min_cvss:
                continue
            if severity_filter and severity != severity_filter.upper():
                continue

            published = (cve.get("published") or "")[:10]
            # Client-side date filter (NVD can't combine it with keyword+severity)
            if published and published < cutoff_str:
                continue

            # Exploit references
            has_exploit = False
            exploit_refs: List[ExploitRef] = []
            for ref in cve.get("references", []):
                ref_url = ref.get("url", "")
                if "Exploit" in (ref.get("tags") or []):
                    has_exploit = True
                    exploit_refs.append(_classify_ref(ref_url))

            if enrich and not has_exploit:
                gh_refs = search_github_poc(cid)
                if gh_refs:
                    has_exploit = True
                    exploit_refs.extend(gh_refs)

            if require_exploit and not has_exploit:
                continue

            results.append(NvdSearchResult(
                cve_id=cid,
                cvss_score=score,
                cvss_severity=severity,
                published=published,
                description=desc,
                has_public_exploit=has_exploit,
                exploit_refs=exploit_refs,
                keyword_matched=kw,
            ))

            if len(results) >= max_results:
                break

        # NVD rate limit: 5 req/30s. Sleep briefly between keyword sweeps.
        time.sleep(0.7)

    # Sort by CVSS desc, then by date desc
    results.sort(key=lambda r: (r.cvss_score or 0, r.published), reverse=True)
    return results[:max_results]


# ─── Patchstack advisory feed ────────────────────────────────────────────────

_PATCHSTACK_RSS = "https://patchstack.com/database/wordpress/feed/"


@dataclass
class HuecoCandidateResult:
    """A HUECO CVE candidate — recent advisory with no confirmed public exploit."""
    cve_id:      str
    plugin_name: str
    description: str
    published:   str            # YYYY-MM-DD
    cvss_score:  Optional[float]
    cvss_severity: str
    source:      str            # "patchstack" | "nvd"
    advisory_url: str = ""


def _parse_patchstack_rss(xml_text: str, days_back: int = 30) -> List[HuecoCandidateResult]:
    """Extract CVE IDs and metadata from Patchstack RSS feed XML."""
    from datetime import datetime, timedelta, timezone
    import email.utils

    cutoff = datetime.now(timezone.utc) - timedelta(days=days_back)
    items: List[HuecoCandidateResult] = []

    # Simple regex XML parsing (no lxml dependency)
    for item_m in re.finditer(r"<item>(.*?)</item>", xml_text, re.S):
        block = item_m.group(1)

        title_m  = re.search(r"<title[^>]*><!\[CDATA\[(.*?)]]></title>|<title[^>]*>(.*?)</title>", block, re.S)
        link_m   = re.search(r"<link[^>]*>(.*?)</link>", block, re.S)
        desc_m   = re.search(r"<description[^>]*><!\[CDATA\[(.*?)]]>|<description[^>]*>(.*?)</description>", block, re.S)
        date_m   = re.search(r"<pubDate[^>]*>(.*?)</pubDate>", block, re.S)

        title    = (title_m.group(1) or title_m.group(2) or "").strip() if title_m else ""
        link     = (link_m.group(1) or "").strip() if link_m else ""
        raw_desc = (desc_m.group(1) or desc_m.group(2) or "").strip() if desc_m else ""
        raw_date = (date_m.group(1) or "").strip() if date_m else ""

        # Parse pubDate (RFC 2822) and filter by cutoff
        pub_iso = ""
        try:
            parsed_dt = email.utils.parsedate_to_datetime(raw_date)
            if parsed_dt < cutoff:
                continue
            pub_iso = parsed_dt.strftime("%Y-%m-%d")
        except Exception:
            pass

        # Extract CVE IDs from title or description
        cve_ids = list(dict.fromkeys(
            m.upper() for m in _CVE_RE.findall(title + " " + raw_desc[:800])
        ))
        if not cve_ids:
            continue

        # Extract plugin name from title: "PluginName <= X.Y.Z" pattern
        plugin_m = re.match(r"^(.+?)\s*(?:<=|<|–|-)\s*[\d.]+", title)
        plugin_name = plugin_m.group(1).strip() if plugin_m else title[:60]

        # Strip HTML tags from description
        clean_desc = re.sub(r"<[^>]+>", " ", raw_desc).strip()[:300]

        for cve_id in cve_ids:
            items.append(HuecoCandidateResult(
                cve_id=cve_id,
                plugin_name=plugin_name,
                description=clean_desc,
                published=pub_iso,
                cvss_score=None,
                cvss_severity="",
                source="patchstack",
                advisory_url=link,
            ))

    return items


def scout_hueco_cves(
    max_results: int = 25,
    days_back:   int = 45,
    min_cvss:    float = 5.0,
    timeout:     float = 15.0,
) -> List[HuecoCandidateResult]:
    """Find recent WordPress plugin CVEs with NO confirmed public exploit from two sources:
    1. Patchstack advisory RSS feed — earliest signal for new WP plugin vulns.
    2. NVD keyword search with `require_exploit=False` — cross-check.

    For each CVE found, cross-checks nomi-sec/PoC-in-GitHub to confirm it is
    truly a HUECO (no PoC repo indexed).  Returns only confirmed HUECOs.

    Rate-limited to stay within NVD's 5 req/30s. Best-effort: returns partial
    results on network errors rather than raising.
    """
    seen_ids: set = set()
    candidates: List[HuecoCandidateResult] = []

    # --- Source 1: Patchstack RSS ---
    try:
        req = urllib.request.Request(
            _PATCHSTACK_RSS,
            headers={"User-Agent": "binoracle/1.0 (security research)"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            rss_xml = r.read().decode("utf-8", "replace")
        ps_items = _parse_patchstack_rss(rss_xml, days_back=days_back)
        for item in ps_items:
            if item.cve_id not in seen_ids:
                seen_ids.add(item.cve_id)
                candidates.append(item)
    except Exception:
        pass

    # --- Source 2: NVD search (wordpress-plugin scope, no exploit required) ---
    try:
        nvd_results = search_nvd_by_scope(
            scope="wordpress-plugin",
            min_cvss=min_cvss,
            days_back=days_back,
            max_results=max_results,
            require_exploit=False,
            enrich=False,          # skip per-CVE enrichment here, do it below
            timeout=timeout,
        )
        for r in nvd_results:
            if r.cve_id not in seen_ids:
                seen_ids.add(r.cve_id)
                candidates.append(HuecoCandidateResult(
                    cve_id=r.cve_id,
                    plugin_name=r.keyword_matched,
                    description=r.description[:300],
                    published=r.published,
                    cvss_score=r.cvss_score,
                    cvss_severity=r.cvss_severity,
                    source="nvd",
                ))
    except Exception:
        pass

    # --- Cross-check: keep only confirmed HUECOs (no GitHub PoC found) ---
    hueco: List[HuecoCandidateResult] = []
    for cand in candidates:
        # Also try to fill cvss_score from NVD if missing (Patchstack items)
        if cand.cvss_score is None:
            try:
                info = fetch_cve(cand.cve_id, timeout=timeout, enrich=True)
                if info.ok:
                    cand.cvss_score   = info.cvss_score
                    cand.cvss_severity = info.cvss_severity
                    if info.has_public_exploit:
                        continue   # has a public exploit — not a HUECO
                time.sleep(0.3)
            except Exception:
                pass
        else:
            # NVD result already enriched with has_public_exploit from search phase
            # Double-check with github PoC search
            poc_refs = search_github_poc(cand.cve_id, timeout=6.0)
            if poc_refs:
                continue  # GitHub PoC found — not a HUECO

        if cand.cvss_score is None or cand.cvss_score >= min_cvss:
            hueco.append(cand)
        if len(hueco) >= max_results:
            break

    # Sort by CVSS desc, recency as tiebreak
    hueco.sort(key=lambda c: (c.cvss_score or 0, c.published), reverse=True)
    return hueco[:max_results]


# ─── Multi-technology HUECO scout ────────────────────────────────────────────

OSV_API = "https://api.osv.dev/v1"

# Maps our tech names → (OSV ecosystem name, NVD scope keys, human label)
_TECH_PROFILE: dict = {
    "wordpress": {
        "nvd_scopes": ["wordpress-plugin"],
        "osv_ecosystem": None,          # Patchstack RSS covers this better
        "label": "WordPress Plugin",
    },
    "python": {
        "nvd_scopes": ["python-django", "python-flask", "python"],
        "osv_ecosystem": "PyPI",
        "label": "Python (PyPI)",
    },
    "nodejs": {
        "nvd_scopes": ["nodejs"],
        "osv_ecosystem": "npm",
        "label": "Node.js (npm)",
    },
    "ruby": {
        "nvd_scopes": ["ruby-rails"],
        "osv_ecosystem": "RubyGems",
        "label": "Ruby (RubyGems)",
    },
    "java": {
        "nvd_scopes": ["java-spring"],
        "osv_ecosystem": "Maven",
        "label": "Java (Maven)",
    },
    "go": {
        "nvd_scopes": ["go"],
        "osv_ecosystem": "Go",
        "label": "Go",
    },
    "php": {
        "nvd_scopes": ["php"],
        "osv_ecosystem": "Packagist",
        "label": "PHP (Packagist)",
    },
    "dotnet": {
        "nvd_scopes": ["dotnet"],
        "osv_ecosystem": "NuGet",
        "label": ".NET (NuGet)",
    },
}

# NVD scopes for techs not already in _SCOPE_PRESETS
_SCOPE_PRESETS.update({
    "go":     ["golang", "go programming language"],
    "dotnet": ["asp.net", "dotnet", ".net core"],
})


def _fetch_osv_recent(
    ecosystem: str,
    days_back: int = 30,
    max_results: int = 50,
    timeout: float = 15.0,
) -> List[HuecoCandidateResult]:
    """Fetch recent CVEs from OSV.dev for a given ecosystem.

    Uses the OSV.dev batch query endpoint, paginating over recently modified
    vulnerabilities. Returns HuecoCandidateResult list (cvss_score may be None).
    """
    from datetime import datetime, timedelta, timezone
    import json as _json

    cutoff = datetime.now(timezone.utc) - timedelta(days=days_back)
    cutoff_str = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")

    results: List[HuecoCandidateResult] = []
    page_token: Optional[str] = None

    for _page in range(8):   # max 8 pages = 800 candidates
        if len(results) >= max_results:
            break
        payload: dict = {
            "package": {"ecosystem": ecosystem},
        }
        if page_token:
            payload["page_token"] = page_token

        try:
            body = _json.dumps(payload).encode()
            req = urllib.request.Request(
                f"{OSV_API}/query",
                data=body,
                headers={"Content-Type": "application/json",
                         "User-Agent": "binoracle/1.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = _json.loads(r.read().decode("utf-8", "replace"))
        except Exception:
            break

        vulns = data.get("vulns") or []
        page_token = data.get("next_page_token")

        for v in vulns:
            if len(results) >= max_results:
                break

            # Date filter
            modified = v.get("modified") or v.get("published") or ""
            if modified and modified < cutoff_str:
                continue

            # Extract CVE ID
            aliases = v.get("aliases") or []
            cve_id = next((a for a in aliases if a.upper().startswith("CVE-")),
                          v.get("id", ""))
            if not cve_id or not cve_id.upper().startswith("CVE-"):
                continue
            cve_id = cve_id.upper()

            # Package name
            affected = v.get("affected") or [{}]
            pkg_name = (affected[0].get("package") or {}).get("name", "")

            # Description
            details = (v.get("details") or v.get("summary") or "")[:300]

            # Published date
            pub_raw = v.get("published") or modified or ""
            pub_iso = pub_raw[:10] if pub_raw else ""

            results.append(HuecoCandidateResult(
                cve_id=cve_id,
                plugin_name=pkg_name,
                description=details,
                published=pub_iso,
                cvss_score=None,
                cvss_severity="",
                source=f"osv/{ecosystem.lower()}",
                advisory_url=f"https://osv.dev/vulnerability/{v.get('id', cve_id)}",
            ))

        if not page_token:
            break
        time.sleep(0.3)

    return results


def scout_hueco_cves_generic(
    techs:       Optional[List[str]] = None,
    min_cvss:    float = 6.0,
    days_back:   int   = 30,
    max_per_tech: int  = 15,
    timeout:     float = 15.0,
    skip_existing: Optional[set] = None,
) -> List[HuecoCandidateResult]:
    """Find recent HUECO CVEs across ALL supported technology stacks.

    techs: list of keys from _TECH_PROFILE, or None for all techs.
           e.g. ['nodejs', 'python', 'java', 'ruby', 'go', 'wordpress']

    For each tech:
      - WordPress: Patchstack RSS (best signal) + NVD
      - Others:    OSV.dev ecosystem query + NVD keyword search

    Cross-checks nomi-sec/PoC-in-GitHub to confirm HUECO status.
    Returns candidates sorted by CVSS desc across all techs.
    """
    if techs is None:
        techs = list(_TECH_PROFILE.keys())

    skip = skip_existing or set()
    seen_ids: set = set(skip)
    all_candidates: List[HuecoCandidateResult] = []

    for tech in techs:
        profile = _TECH_PROFILE.get(tech)
        if not profile:
            continue

        tech_candidates: List[HuecoCandidateResult] = []

        # --- WordPress: Patchstack RSS ---
        if tech == "wordpress":
            try:
                req = urllib.request.Request(
                    _PATCHSTACK_RSS,
                    headers={"User-Agent": "binoracle/1.0 (security research)"},
                )
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    rss_xml = r.read().decode("utf-8", "replace")
                for item in _parse_patchstack_rss(rss_xml, days_back=days_back):
                    if item.cve_id not in seen_ids:
                        seen_ids.add(item.cve_id)
                        tech_candidates.append(item)
            except Exception:
                pass

        # --- OSV.dev: ecosystem CVEs (non-WordPress) ---
        osv_eco = profile.get("osv_ecosystem")
        if osv_eco:
            try:
                osv_items = _fetch_osv_recent(
                    osv_eco, days_back=days_back,
                    max_results=max_per_tech * 3, timeout=timeout)
                for item in osv_items:
                    if item.cve_id not in seen_ids:
                        seen_ids.add(item.cve_id)
                        tech_candidates.append(item)
            except Exception:
                pass

        # --- NVD keyword search for this tech ---
        for scope in profile.get("nvd_scopes", []):
            if len(tech_candidates) >= max_per_tech * 2:
                break
            try:
                nvd_results = search_nvd_by_scope(
                    scope=scope,
                    min_cvss=min_cvss,
                    days_back=days_back,
                    max_results=max_per_tech,
                    require_exploit=False,
                    enrich=False,
                    timeout=timeout,
                )
                for r in nvd_results:
                    if r.cve_id not in seen_ids:
                        # Skip immediately if NVD already flagged a public exploit
                        if r.has_public_exploit:
                            continue
                        seen_ids.add(r.cve_id)
                        tech_candidates.append(HuecoCandidateResult(
                            cve_id=r.cve_id,
                            plugin_name=r.keyword_matched or scope,
                            description=r.description[:300],
                            published=r.published,
                            cvss_score=r.cvss_score,
                            cvss_severity=r.cvss_severity,
                            source="nvd",
                        ))
            except Exception:
                pass
            time.sleep(1.0)   # conservative: NVD 5 req/30s across all techs

        # --- Cross-check: confirm HUECO status (no public PoC) ---
        confirmed: List[HuecoCandidateResult] = []
        for cand in tech_candidates:
            # OSV items have no CVSS yet — enrich from NVD
            if cand.cvss_score is None:
                try:
                    info = fetch_cve(cand.cve_id, timeout=timeout, enrich=True)
                    if info.ok:
                        cand.cvss_score    = info.cvss_score
                        cand.cvss_severity = info.cvss_severity
                        if info.has_public_exploit:
                            time.sleep(0.3)
                            continue
                    time.sleep(0.5)
                except Exception:
                    pass
            else:
                # NVD items: quick GitHub PoC double-check (lightweight)
                try:
                    poc_refs = search_github_poc(cand.cve_id, timeout=6.0)
                    if poc_refs:
                        continue
                except Exception:
                    pass   # network error → assume no PoC, keep candidate

            if cand.cvss_score is None or cand.cvss_score >= min_cvss:
                cand.plugin_name = f"[{tech}] {cand.plugin_name}"
                confirmed.append(cand)
            if len(confirmed) >= max_per_tech:
                break

        all_candidates.extend(confirmed)

    # Global sort: CVSS desc, then recency
    all_candidates.sort(key=lambda c: (c.cvss_score or 0, c.published), reverse=True)
    return all_candidates


def load_hueco_queue(queue_path: str) -> List[str]:
    """Load list of CVE IDs already in the queue file (one per line)."""
    if not os.path.exists(queue_path):
        return []
    with open(queue_path, encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip().startswith("CVE-")]


def append_hueco_queue(queue_path: str, candidates: List[HuecoCandidateResult]) -> int:
    """Append new HUECO candidates to the queue file. Returns count added."""
    existing = set(load_hueco_queue(queue_path))
    new_items = [c for c in candidates if c.cve_id not in existing]
    if not new_items:
        return 0
    os.makedirs(os.path.dirname(queue_path), exist_ok=True)
    with open(queue_path, "a", encoding="utf-8") as fh:
        for c in new_items:
            # Format: CVE-YYYY-NNNNN|tech-label|cvss|description_snippet
            desc_short = (c.description or "")[:80].replace("|", " ").replace("\n", " ")
            fh.write(f"{c.cve_id}|{c.plugin_name}|{c.cvss_score or '?'}|{desc_short}\n")
    return len(new_items)


def search_cves_by_product(product: str, keywords: Optional[List[str]] = None,
                           limit: int = 5, min_cvss: float = 7.0,
                           timeout: float = 10.0) -> List[CVEInfo]:
    """G31: Search NVD for CVEs affecting `product` matching optional keyword list.

    Returns up to `limit` CVEInfo objects with cvss_score >= min_cvss.
    Uses NVD /rest/json/cves/2.0 keyword search.  Non-fatal.
    """
    if not product:
        return []
    kws = keywords or []
    # Build search query: "product keyword1 OR keyword2"
    _q_parts = [product]
    if kws:
        _q_parts.append(" ".join(kws[:3]))  # limit query length
    keyword_q = " ".join(_q_parts)
    keyword_q = re.sub(r"[^a-zA-Z0-9 .-]", " ", keyword_q).strip()[:100]
    try:
        _base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        _url = f"{_base}?keywordSearch={urllib.parse.quote(keyword_q)}&resultsPerPage={limit * 2}"
        req = urllib.request.Request(_url, headers={"User-Agent": "binoracle/cvesearch"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
        results: List[CVEInfo] = []
        for vuln in (data.get("vulnerabilities") or []):
            cve_data = vuln.get("cve", {})
            cve_id = cve_data.get("id", "")
            if not cve_id:
                continue
            descs = cve_data.get("descriptions") or []
            desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
            cvss_score, _sev, _vec = extract_cvss_from_nvd_metrics(cve_data.get("metrics", {}))
            cvss_score = cvss_score or 0.0
            if cvss_score < min_cvss:
                continue
            # Filter to ones matching any keyword
            if kws:
                desc_lower = desc.lower()
                if not any(kw.lower() in desc_lower for kw in kws):
                    continue
            info = CVEInfo(
                cve_id=cve_id,
                description=desc,
                cvss_score=cvss_score,
                cvss_severity="",
                ok=True,
            )
            results.append(info)
            if len(results) >= limit:
                break
        return results
    except Exception:
        return []
