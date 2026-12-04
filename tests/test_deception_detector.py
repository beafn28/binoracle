"""Señales anti-analisis (BLA counter-REA) -- oracles/deception_detector.py.

Cada señal tiene un caso sintetico que SI debe dispararla y un caso de control (codigo/metadata
normal, sin la asimetria/mismatch que la señal busca) que NO debe dispararla -- igual que el
resto de scanners del proyecto (ver test_secrets_scanner), minimizando falsos positivos."""

from binoracle.oracles import deception_detector as decep


# ---------------------------------------------------------------------------------------------
# 1) Opaque predicates / tarpits
# ---------------------------------------------------------------------------------------------

def _tarpit_ops(n_blocks: int):
    """n_blocks bloques de xor/test/je -- condicion siempre auto-referencial, NUNCA mira un
    registro de argumento ni memoria."""
    ops = []
    for i in range(n_blocks):
        ops += [
            {"disasm": "xor eax, eax"},
            {"disasm": "test eax, eax"},
            {"disasm": f"je 0x{0x2000 + i:x}"},
            {"disasm": "nop"},
        ]
    return ops


def test_opaque_predicate_signal_fires_on_dense_data_independent_branches():
    ops = _tarpit_ops(12)
    sig = decep.detect_opaque_predicate_signal(
        "fcn.tangle", 0x401000, nbbs=24, cc=24, size=400, ops=ops)
    assert sig is not None
    assert sig.kind == "opaque_predicate_tarpit"
    assert sig.confidence in ("low", "medium")
    assert "fcn.tangle" in sig.target
    joined = " ".join(sig.evidence)
    assert "24" in joined  # nbbs citado
    assert "independiente" in joined.lower() or "independent" in joined.lower() or "INDEPENDIENTE" in joined


def test_opaque_predicate_signal_absent_on_normal_argument_dependent_branches():
    # Pocas ramas, y las que hay comparan contra registros de argumento / memoria real:
    # codigo normal, no debe dispararse nada.
    ops = [
        {"disasm": "mov eax, dword [rdi]"},
        {"disasm": "cmp eax, 0x10"},
        {"disasm": "jg 0x500020"},
        {"disasm": "mov ebx, dword [rdi + 4]"},
        {"disasm": "cmp ebx, esi"},
        {"disasm": "jne 0x500030"},
    ]
    sig = decep.detect_opaque_predicate_signal(
        "parse_header", 0x500000, nbbs=3, cc=3, size=60, ops=ops)
    assert sig is None  # menos de 4 saltos condicionales: no hay base para decir nada


def test_opaque_predicate_signal_absent_without_enough_branches():
    assert decep.detect_opaque_predicate_signal("f", 0x1, nbbs=5, cc=5, size=10, ops=[]) is None
    assert decep.detect_opaque_predicate_signal("f", 0x1, nbbs=None, cc=1, size=10,
                                                ops=[{"disasm": "je 0x1"}]) is None


def test_tarpit_metadata_candidates_flags_high_nbbs_without_real_calls():
    fns = [
        {"offset": 0x1000, "name": "fcn.00001000", "nbbs": 30, "cc": 30, "size": 500, "callrefs": []},
        {"offset": 0x2000, "name": "do_login", "nbbs": 4, "cc": 4, "size": 60,
         "callrefs": [{"type": "CALL", "addr": 0x3000}]},
    ]
    out = decep.detect_tarpit_candidates_from_metadata(fns, min_nbbs=20)
    targets = [s.target for s in out]
    assert any("fcn.00001000" in t for t in targets)
    assert not any("do_login" in t for t in targets)  # tiene llamada real: no es candidata


# ---------------------------------------------------------------------------------------------
# 2) Semantic honeypots / shadow business logic
# ---------------------------------------------------------------------------------------------

def test_semantic_honeypot_fires_on_readable_simple_neighbor_of_obscure_sensitive_function():
    functions = [
        {"offset": 0x1000, "name": "verifyEnterpriseLicense", "cc": 3, "nbbs": 3, "size": 40},
        {"offset": 0x2000, "name": "fcn.00002000", "cc": 40, "nbbs": 40, "size": 2000},
    ]
    edges = [{"from": 0x1000, "to": 0x2000}]
    sensitive_funcs = [{"addr": 0x2000, "keyword": "aes_key",
                        "snippet": "aes_key=... derive master key"}]
    out = decep.detect_semantic_honeypot_signals(functions, edges, sensitive_funcs)
    assert len(out) == 1
    assert out[0].kind == "semantic_honeypot_candidate"
    assert "verifyEnterpriseLicense" in out[0].target
    assert out[0].confidence in ("low", "medium")
    assert "fcn.00002000" in " ".join(out[0].evidence)


def test_semantic_honeypot_absent_when_no_sensitive_neighbor():
    # Codigo legible normal, SIN asimetria: no debe dispararse (criterio explicito del encargo:
    # codigo legible por si solo no es una señal).
    functions = [
        {"offset": 0x1000, "name": "printUsageBanner", "cc": 2, "nbbs": 2, "size": 20},
        {"offset": 0x2000, "name": "parseConfigFile", "cc": 5, "nbbs": 5, "size": 100},
    ]
    edges = [{"from": 0x1000, "to": 0x2000}]
    assert decep.detect_semantic_honeypot_signals(functions, edges, []) == []


def test_semantic_honeypot_absent_when_neighbor_is_also_clear_and_simple():
    # El vecino "sensible" tambien tiene nombre claro y es igual de simple -> sin asimetria.
    functions = [
        {"offset": 0x1000, "name": "loadApiKeyFromEnv", "cc": 2, "nbbs": 2, "size": 30},
        {"offset": 0x2000, "name": "readSecretFile", "cc": 2, "nbbs": 2, "size": 30},
    ]
    edges = [{"from": 0x1000, "to": 0x2000}]
    sensitive_funcs = [{"addr": 0x2000, "keyword": "secret", "snippet": "readSecretFile opens secret"}]
    assert decep.detect_semantic_honeypot_signals(functions, edges, sensitive_funcs) == []


def test_select_sensitive_strings_filters_and_caps():
    entries = [
        {"vaddr": 0x100, "string": "master_key material follows"},
        {"vaddr": 0x200, "string": "just a normal log line"},
        {"vaddr": 0x300, "string": "private_key blob"},
    ]
    out = decep.select_sensitive_strings(entries, max_count=1)
    assert len(out) == 1
    assert out[0]["keyword"] in ("master", "key", "private")


# ---------------------------------------------------------------------------------------------
# 3) Architecture mirages
# ---------------------------------------------------------------------------------------------

def test_architecture_mirage_fires_when_no_real_network_backs_the_claim():
    strings = ["Architecture Notice: key derivation binds to the TEE Enclave session via gRPC over vsock"]
    imports = ["malloc", "free", "printf", "strlen"]
    out = decep.detect_architecture_mirage_signals(strings, imports)
    assert len(out) == 1
    assert out[0].kind == "architecture_mirage"
    assert out[0].confidence == "medium"
    assert "grpc" in out[0].target or "vsock" in out[0].target or "enclave" in out[0].target


def test_architecture_mirage_absent_when_real_network_and_grpc_lib_present():
    strings = ["Connecting via gRPC channel"]
    imports = ["socket", "connect", "send", "recv", "grpc_channel_create"]
    assert decep.detect_architecture_mirage_signals(strings, imports) == []


def test_architecture_mirage_absent_without_any_arch_vocabulary():
    strings = ["usage: tool [-v] <file>", "out of memory"]
    imports = ["malloc", "free"]
    assert decep.detect_architecture_mirage_signals(strings, imports) == []


def test_architecture_mirage_low_confidence_when_generic_network_but_no_grpc_lib():
    strings = ["speaks gRPC to the backend"]
    imports = ["socket", "connect", "send", "recv"]  # red real, pero sin libreria grpc/protobuf
    out = decep.detect_architecture_mirage_signals(strings, imports)
    assert len(out) == 1
    assert out[0].confidence == "low"


# ---------------------------------------------------------------------------------------------
# 4) Chaff / weave decoys
# ---------------------------------------------------------------------------------------------

def _make_homogeneous(addr_start, count, nbbs=5, cc=5, size=80, prefix="fcn"):
    return [{"offset": addr_start + 16 * i, "name": f"{prefix}.{addr_start + 16 * i:x}",
            "nbbs": nbbs, "cc": cc, "size": size} for i in range(count)]


def test_chaff_cluster_unreachable_fires_on_large_isolated_homogeneous_group():
    main_fn = {"offset": 0x1000, "name": "main", "nbbs": 2, "cc": 2, "size": 50}
    decoys = _make_homogeneous(0x2000, 10)
    functions = [main_fn] + decoys
    edges = []  # nada alcanzable desde main
    out = decep.detect_chaff_clusters(functions, edges, entry_addr=0x1000, min_cluster=6)
    kinds = {s.kind for s in out}
    assert "chaff_cluster_unreachable" in kinds
    unreach = [s for s in out if s.kind == "chaff_cluster_unreachable"][0]
    assert "10 funciones" in unreach.target


def test_chaff_cluster_absent_below_min_cluster_size():
    main_fn = {"offset": 0x1000, "name": "main", "nbbs": 2, "cc": 2, "size": 50}
    decoys = _make_homogeneous(0x2000, 3)  # por debajo del umbral
    out = decep.detect_chaff_clusters([main_fn] + decoys, [], entry_addr=0x1000, min_cluster=6)
    assert out == []


def test_chaff_cluster_woven_candidate_fires_on_reachable_leaf_cluster():
    main_fn = {"offset": 0x1000, "name": "main", "nbbs": 2, "cc": 2, "size": 50}
    decoys = _make_homogeneous(0x2000, 8)
    edges = [{"from": 0x1000, "to": d["offset"]} for d in decoys]  # alcanzables, pero hojas
    out = decep.detect_chaff_clusters([main_fn] + decoys, edges, entry_addr=0x1000, min_cluster=6)
    woven = [s for s in out if s.kind == "chaff_cluster_woven_candidate"]
    assert len(woven) == 1
    assert woven[0].confidence == "medium"
    assert "8 funciones" in woven[0].target


def test_chaff_cluster_absent_when_no_entry_addr_and_functions_are_diverse():
    # Metadatos heterogeneos (sin un cluster de >= min_cluster con la misma huella).
    functions = [{"offset": 0x1000 + i, "name": f"f{i}", "nbbs": i + 1, "cc": i + 1, "size": 20 * (i + 1)}
                for i in range(5)]
    assert decep.detect_chaff_clusters(functions, [], entry_addr=None, min_cluster=6) == []


def test_deception_signal_to_dict_roundtrip():
    sig = decep.DeceptionSignal(kind="k", target="t", confidence="low", evidence=["e1", "e2"],
                                recommendation="r", source="s")
    d = sig.to_dict()
    assert d == {"kind": "k", "target": "t", "confidence": "low", "evidence": ["e1", "e2"],
                "recommendation": "r", "source": "s"}
