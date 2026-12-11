"""RAG knowledge base: indexing + retrieval relevance."""

import collections
import json
from unittest.mock import patch

from binoracle.rag import Chunk, KnowledgeBase, _minmax_norm, get_kb, query_from_facts


def test_kb_loads_chunks():
    kb = get_kb()
    assert len(kb.chunks) > 20
    docs = {c.doc for c in kb.chunks}
    for expected in ("ret2win", "rop", "ret2libc", "format-string", "heap", "mitigations"):
        assert expected in docs


def test_retrieval_is_relevant():
    kb = get_kb()
    # For each query the retriever must return, in its top-3, content that actually covers the
    # topic. We check that a distinctive keyword appears in the retrieved CONTENT (title+text),
    # not a specific file name: several curated sheets and imported skills cover overlapping
    # techniques, so asserting an exact doc id is brittle. This tests real relevance.
    cases = {
        "format string percent n arbitrary write": ("%n", "format"),
        "execve syscall rop chain static binary": ("execve",),
        "ret2win gift win function jump no leak": ("ret2win", "win"),
        "double free tcache poisoning": ("tcache",),
        "tcache key clear zeroes GOT neighbor malloc free@GOT win": ("key", "got"),
        "use after free vtable dangling object": ("vtable", "use", "uaf"),
        "leak libc puts then call system shell": ("libc", "system"),
        "commit_creds prepare_kernel_cred modprobe": ("commit_creds", "modprobe"),
        "addrof fakeobj type confusion float array": ("fakeobj", "addrof"),
        "open read write flag seccomp sandbox": ("seccomp", "orw"),
    }
    for query, keywords in cases.items():
        hits = kb.retrieve(query, k=3)
        assert hits, f"no hits for {query!r}"
        blob = " ".join((c.title + " " + c.text).lower() for c, _ in hits)
        assert any(kw.lower() in blob for kw in keywords), f"{query!r} -> {[c.doc for c,_ in hits]}"


def test_context_for_is_bounded():
    kb = get_kb()
    ctx = kb.context_for("ret2libc leak puts got system", k=4, max_chars=800)
    assert ctx and len(ctx) <= 900  # bound + small header slack


def test_query_from_facts():
    q = query_from_facts({
        "mitigations": {"NX": "enabled", "PIE": "no", "Canary": "no"},
        "imports": ["gets", "system"],
        "primitives": ["ret2win"],
    })
    assert "ret2win" in q and "gets" in q


def test_empty_query_returns_nothing():
    assert get_kb().retrieve("", k=3) == []


def _bare_kb(chunks):
    """KnowledgeBase con chunks sinteticos, sin pasar por __init__ (evita tocar disco/red)."""
    kb = KnowledgeBase.__new__(KnowledgeBase)
    kb.chunks = chunks
    kb._seen_chunks = set()
    kb.idf = {}
    kb._build_idf()
    kb.embeds = None
    kb.embed_mode = "off"
    kb._use_expand_llm = False
    kb._use_rerank = False
    kb._expand_cache = {}
    kb._embed_model = "sentinel-embed-model"
    kb._ollama = "http://unused.invalid"
    return kb


def test_minmax_norm():
    assert _minmax_norm([]) == []
    assert _minmax_norm([0.4, 0.4, 0.4]) == [0.0, 0.0, 0.0]   # pool degenerado: sin senal
    got = _minmax_norm([0.1, 0.3, 0.2])
    assert [round(v, 9) for v in got] == [0.0, 1.0, 0.5]


def test_blend_normalizes_before_mixing_not_raw_cosine():
    """Concern 1 (scale-mismatch raw blend): lexico TF-IDF y coseno de embeddings viven en
    escalas numericas muy distintas en la practica (medido en vivo contra la KB real con
    bge-m3: lexico tipicamente 0.0-0.3, embeddings 0.3-0.6+ incluso para contenido relacionado
    pero no exacto). Blendear coseno CRUDO 50/50 deja que domine casi sin condicion el lado de
    mayor escala absoluta, en vez de dar a cada senal su mitad real de influencia.

    Este caso sintetico aisla exactamente eso con 3 chunks (A = parafrasis real: cero solape
    lexico pero el MEJOR coseno de embeddings del pool; B = coincidencia lexica moderada en un
    tema secundario; C = falso-positivo lexico fuerte -- comparte terminos pero es semanticamente
    el mas alejado, coseno de embeddings mas bajo del pool):

      chunk   s_lex   s_emb
      A       0.00    0.50   (mejor match semantico, cero overlap de palabras)
      B       0.15    0.40
      C       0.65    0.10   (mayor solape lexico, pero el menos relacionado semanticamente)

    Blend CRUDO 0.5*s_emb+0.5*s_lex (formula pre-fix): A=0.250, B=0.275, C=0.375 -> A queda
    ULTIMO a pesar de ser el mejor match semantico del pool. Si este test corre contra el
    retrieve() pre-fix (raw blend), falla: A terminaria por debajo de B. Con la normalizacion
    min-max por pool (fix), A pasa a competir de tu a tu por el primer puesto."""
    chunks = [
        Chunk(doc="paraphrase-real-match", title="A", text="alpha", tf=collections.Counter({"alpha": 1})),
        Chunk(doc="moderate-overlap", title="B", text="beta", tf=collections.Counter({"beta": 1})),
        Chunk(doc="lexical-false-positive", title="C", text="gamma", tf=collections.Counter({"gamma": 1})),
    ]
    kb = _bare_kb(chunks)

    s_lex_by_doc = {"paraphrase-real-match": 0.00, "moderate-overlap": 0.15, "lexical-false-positive": 0.65}
    s_emb_by_doc = {"paraphrase-real-match": 0.50, "moderate-overlap": 0.40, "lexical-false-positive": 0.10}

    # Sanity: con la formula VIEJA (blend crudo), A queda ultimo -- confirma que el escenario
    # sintetico reproduce el problema descrito, no solo una afirmacion sin verificar.
    raw_blend = {d: 0.5 * s_emb_by_doc[d] + 0.5 * s_lex_by_doc[d] for d in s_lex_by_doc}
    assert raw_blend["paraphrase-real-match"] < raw_blend["moderate-overlap"] < raw_blend["lexical-false-positive"], (
        "el escenario sintetico no reproduce el scale-mismatch esperado"
    )

    kb.embeds = [[c.doc] for c in chunks]   # vector sentinela: [doc_id], resuelto por el fake _cos_list
    # `self._vec(c.tf)` (lado lexico real, sin mockear) devuelve un dict cuya UNICA clave es el
    # termino propio de ese chunk ("alpha"/"beta"/"gamma") -- el fake de `_cos` se engancha a eso,
    # no al nombre del doc, para no tener que mockear `_vec` tambien.
    term_to_s_lex = {"alpha": s_lex_by_doc["paraphrase-real-match"],
                     "beta": s_lex_by_doc["moderate-overlap"],
                     "gamma": s_lex_by_doc["lexical-false-positive"]}

    def fake_cos(a, b):
        key = next(iter(b), None)
        return term_to_s_lex.get(key, 0.0)

    def fake_cos_list(_q_emb, embed_vec):
        return s_emb_by_doc.get(embed_vec[0], 0.0)

    with patch.object(KnowledgeBase, "_cos", staticmethod(fake_cos)), \
         patch("binoracle.rag._cos_list", fake_cos_list), \
         patch.object(kb, "_ollama_embed", lambda texts: ["q-sentinel"]):
        hits = kb.retrieve("probe", k=3, min_score=0.0)

    ranking = [c.doc for c, _s in hits]
    scores = {c.doc: s for c, s in hits}
    # Post-fix (normalizado): la parafrasis real ya no queda enterrada por el falso-positivo
    # lexico -- debe competir por el primer puesto, nunca quedar ultima como en el blend crudo.
    assert ranking[-1] != "paraphrase-real-match", (
        f"la parafrasis real sigue quedando ultima tras blendear -- normalizacion no aplicada: {ranking}"
    )
    assert scores["paraphrase-real-match"] > scores["moderate-overlap"], (
        "normalizado, la parafrasis real (mejor coseno de embeddings del pool) deberia superar "
        f"a la coincidencia lexica moderada: {scores}"
    )


def test_blend_unchanged_when_embeddings_off():
    """El nucleo TF-IDF puro (embeddings apagados, self.embeds is None) no debe cambiar de
    comportamiento con el fix: retrieve() debe devolver exactamente el coseno lexico crudo,
    sin normalizar nada (no hay segunda senal con la que blendear)."""
    chunks = [
        Chunk(doc="docA", title="A", text="overflow stack buffer", tf=collections.Counter({"overflow": 1, "stack": 1, "buffer": 1})),
        Chunk(doc="docB", title="B", text="heap tcache", tf=collections.Counter({"heap": 1, "tcache": 1})),
    ]
    kb = _bare_kb(chunks)
    assert kb.embeds is None
    hits = kb.retrieve("overflow stack buffer", k=2, min_score=0.0)
    assert hits
    top_chunk, top_score = hits[0]
    expected = kb._cos(kb._vec(collections.Counter(kb._expand({"overflow", "stack", "buffer"}))),
                        kb._vec(top_chunk.tf))
    assert abs(top_score - expected) < 1e-9


def test_incremental_embedding_cache_only_embeds_changed_chunks(tmp_path, monkeypatch):
    """Concern 2 (all-or-nothing cache): con la cache VIEJA (clave = hash del KB entero
    concatenado), editar un solo chunk invalidaba la cache completa y forzaba reembeber TODO
    el KB. Con la cache incremental (clave por chunk), los chunks sin cambios deben reusar su
    vector cacheado y solo se llama a `_ollama_embed` para el chunk nuevo/editado.

    Si este test corre contra `_init_embeddings` pre-fix, falla: la primera llamada ya
    devuelve una cache-key sobre el blob entero, asi que tras editar un chunk, `_ollama_embed`
    se invoca para los 3 chunks de nuevo (0 reuso) en vez de solo 1."""
    monkeypatch.setattr("binoracle.rag._cache_dir", lambda: tmp_path)

    def make_chunks(body_b):
        return [
            Chunk(doc="a", title="A", text="texto A", tf=collections.Counter({"a": 1})),
            Chunk(doc="b", title="B", text=body_b, tf=collections.Counter({"b": 1})),
            Chunk(doc="c", title="C", text="texto C", tf=collections.Counter({"c": 1})),
        ]

    calls = {"n": 0, "texts": []}

    def fake_ollama_embed(texts):
        calls["n"] += 1
        calls["texts"].append(list(texts))
        return [[float(len(t))] for t in texts]   # vector determinista cualquiera

    # --- 1a carga: cache vacia, los 3 chunks son "nuevos" -> se embeben los 3 ---
    kb1 = _bare_kb(make_chunks("texto B original"))
    with patch.object(kb1, "_ollama_embed", fake_ollama_embed):
        kb1._init_embeddings()
    assert kb1.embeds is not None and len(kb1.embeds) == 3
    assert calls["n"] == 1 and len(calls["texts"][0]) == 3, "la primera carga debe embeber los 3 chunks"

    cache_path = tmp_path / "emb_cache.json"
    assert cache_path.exists()
    assert len(json.loads(cache_path.read_text())) == 3

    # --- learn edita SOLO el chunk B (simula reload_kb tras `binoracle learn`) ---
    calls["n"] = 0
    calls["texts"] = []
    kb2 = _bare_kb(make_chunks("texto B EDITADO por learn"))
    with patch.object(kb2, "_ollama_embed", fake_ollama_embed):
        kb2._init_embeddings()
    assert kb2.embeds is not None and len(kb2.embeds) == 3
    assert calls["n"] == 1, "solo deberia haber UNA llamada a _ollama_embed (para el chunk cambiado)"
    assert len(calls["texts"][0]) == 1, (
        f"deberia reembeber solo el chunk editado, no todo el KB: se pidieron {len(calls['texts'][0])}"
    )
    assert "EDITADO" in calls["texts"][0][0]

    # --- reload sin ningun cambio: cache hit total, cero llamadas a _ollama_embed ---
    calls["n"] = 0
    kb3 = _bare_kb(make_chunks("texto B EDITADO por learn"))
    with patch.object(kb3, "_ollama_embed", fake_ollama_embed):
        kb3._init_embeddings()
    assert calls["n"] == 0, "sin cambios en el KB, no deberia llamarse a _ollama_embed en absoluto"
    assert kb3.embeds is not None and len(kb3.embeds) == 3

    # El cache en disco se autolimpia: solo quedan las 3 claves de los chunks ACTUALES, nunca
    # un vector huerfano del contenido viejo de B ("texto B original").
    final_cache = json.loads(cache_path.read_text())
    assert len(final_cache) == 3
