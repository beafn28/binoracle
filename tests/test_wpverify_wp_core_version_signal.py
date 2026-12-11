"""Regresion para el gap de arquitectura diagnosticado hace 9 dias con CVE-2026-28142 (Web
Directory Free) y documentado en CAMPAIGN_2026-12-05.md (entrada 2026-12-11): `_bootstrap_lab` en
wpverify.py detecta un fallo de activacion de plugin por un fatal de PHP 8 ("Cannot make non
static method WP_List_Table::no_items() static in class w2dc_manage_content_fields_table" -- un
conflicto de firma de metodo con una clase BASE de WordPress CORE) y reintenta variando solo la
version de PHP de la imagen Docker (wordpress:php8.2-apache <-> wordpress:php7.4-apache) -- pero
para este caso concreto el error persiste IDENTICO en ambas versiones de PHP, porque ambas
imagenes llevan el MISMO WordPress core reciente (el tag de la imagen solo fija el interprete
PHP, nunca el core). El motor nunca reconocia esta distincion: trataba "sigue fallando tras el
retry" igual sin importar si el error cambio o no.

Fix: `_php_fatal_signature()` extrae una firma normalizada y comparable del error fatal, e
`_is_wp_core_version_signal()` compara la firma ANTES/DESPUES del retry de PHP -- identica =
senal inequivoca de problema de VERSION DE WORDPRESS CORE, no de PHP. `_wp_core_pin_tag()`
construye el tag Docker Hub real (`wordpress:5.8-php7.4-apache`, confirmado contra el registry de
Docker Hub -- ver comentario de modulo sobre _WP_CORE_FALLBACK_VERSION) que `_bootstrap_lab` usa
para el reintento de ultimo recurso con un core antiguo fijado.

Protocolo fail-before/pass-after (ver CAMPAIGN_2026-12-05.md): estos tests fallaban con el codigo
anterior al commit de este fix (ninguna de estas tres funciones existia) -- confirmado via
`git stash` antes de escribir la implementacion."""
from __future__ import annotations

from binoracle.workflows import wpverify


# ── _php_fatal_signature: extraccion y normalizacion ──────────────────────────────────────────

def test_extracts_wp_list_table_signature_from_real_cve_2026_28142_log():
    """El log real (docker logs del contenedor WP) para CVE-2026-28142 -- confirmado en la
    investigacion original -- debe reconocerse como un fatal de "metodo no estatico hecho
    estatico" contra una clase de WordPress CORE (WP_List_Table), no del plugin."""
    log = (
        "PHP Fatal error:  Uncaught Error: Cannot make non static method "
        "WP_List_Table::no_items() static in class w2dc_manage_content_fields_table in "
        "/var/www/html/wp-content/plugins/web-directory-free/includes/class-table.php:142\n"
        "Stack trace:\n#0 {main}\n  thrown in "
        "/var/www/html/wp-content/plugins/web-directory-free/includes/class-table.php on line 142"
    )
    sig = wpverify._php_fatal_signature(log)
    assert sig is not None
    assert "wp_list_table::no_items()" in sig
    assert "w2dc_manage_content_fields_table" in sig


def test_signature_normalizes_away_volatile_path_and_line_number():
    """La MISMA clase de error, pero restablecida con una ruta/linea distinta (lo que pasaria si
    OPcache o el propio PHP reportara un numero de linea ligeramente distinto entre una ejecucion
    y otra del MISMO contenedor/imagen), debe seguir comparando IGUAL -- si no, el chequeo de
    'firma identica' tendria falsos negativos incluso cuando el error es, de hecho, el mismo."""
    log_run1 = (
        "Cannot make non static method WP_List_Table::no_items() static in class "
        "w2dc_manage_content_fields_table in /var/www/html/wp-content/plugins/foo/a.php on line 142"
    )
    log_run2 = (
        "Cannot make non static method WP_List_Table::no_items() static in class "
        "w2dc_manage_content_fields_table in /var/www/html/wp-content/plugins/foo/a.php on line 9001"
    )
    assert wpverify._php_fatal_signature(log_run1) == wpverify._php_fatal_signature(log_run2)


def test_returns_none_for_text_with_no_known_fatal_pattern():
    """Un log sin ningun patron de fatal reconocido (p.ej. porque la activacion de verdad tuvo
    exito la segunda vez) no debe inventarse una firma -- None es la senal correcta de 'esto no
    es un fatal reconocido', distinta de 'es un fatal, pero no coincide'."""
    assert wpverify._php_fatal_signature("Plugin 'foo' activated.\nSuccess: Activated.") is None
    assert wpverify._php_fatal_signature("") is None
    assert wpverify._php_fatal_signature(None) is None


# ── _is_wp_core_version_signal: el nucleo de la distincion pedida ─────────────────────────────

def test_identical_signature_across_php_retry_is_the_core_version_signal():
    """Caso diagnosticado en vivo: el MISMO fatal, letra por letra (normalizado), en PHP 8.2 y en
    PHP 7.4 -- esto es la senal inequivoca de que el problema es de VERSION DE WORDPRESS CORE
    (ambas imagenes llevan el mismo core reciente), no de PHP."""
    log_php82 = (
        "Cannot make non static method WP_List_Table::no_items() static in class "
        "w2dc_manage_content_fields_table in /var/www/html/wp-content/plugins/x/t.php on line 142"
    )
    log_php74 = (
        "Cannot make non static method WP_List_Table::no_items() static in class "
        "w2dc_manage_content_fields_table in /var/www/html/wp-content/plugins/x/t.php on line 142"
    )
    sig_before = wpverify._php_fatal_signature(log_php82)
    sig_after = wpverify._php_fatal_signature(log_php74)
    assert wpverify._is_wp_core_version_signal(sig_before, sig_after) is True


def test_different_signature_across_php_retry_is_a_normal_php_compat_case():
    """Caso contrastante (lo que el motor YA maneja bien desde antes de este fix): la version de
    PHP realmente cambio el error -- p.ej. create_function() crashea en PHP 8 pero el fatal de
    PHP 7.4, si lo hay, es otro completamente distinto. Esto debe tratarse como un reintento de
    PHP normal, NUNCA como la senal de version de WordPress core."""
    log_php82 = "Fatal error: Uncaught Error: Call to undefined function create_function()"
    log_php74 = "Fatal error: Uncaught Error: Call to undefined function some_other_removed_api()"
    sig_before = wpverify._php_fatal_signature(log_php82)
    sig_after = wpverify._php_fatal_signature(log_php74)
    assert sig_before != sig_after
    assert wpverify._is_wp_core_version_signal(sig_before, sig_after) is False


def test_resolved_after_retry_is_not_the_core_version_signal():
    """Caso contrastante clave: la activacion FALLABA en PHP 8 pero tiene EXITO tras el retry con
    PHP 7.4 (no hay ningun fatal la segunda vez) -- el caso normal y mas comun del retry de PHP
    que ya funcionaba antes de este fix. sig_after es None (no hay fatal que reconocer), asi que
    NUNCA debe confundirse con la senal de version de WordPress core."""
    log_php82 = "Fatal error: Uncaught Error: Call to undefined function create_function()"
    log_php74_after_retry = "Success: Plugin 'foo' activated."
    sig_before = wpverify._php_fatal_signature(log_php82)
    sig_after = wpverify._php_fatal_signature(log_php74_after_retry)
    assert sig_after is None
    assert wpverify._is_wp_core_version_signal(sig_before, sig_after) is False


def test_both_none_is_not_the_core_version_signal():
    """Si NINGUNO de los dos intentos produjo un fatal reconocido (p.ej. el fallo real es otra
    cosa -- timeout de red, DNS de MySQL, etc. -- no un fatal de PHP en absoluto), comparar
    None == None no debe disparar la senal: no hay ninguna firma concreta que de verdad se
    repita, solo dos fallos sin diagnostico que coinciden en no tener diagnostico."""
    assert wpverify._is_wp_core_version_signal(None, None) is False


# ── _wp_core_pin_tag: construccion del tag real de Docker Hub ─────────────────────────────────

def test_wp_core_pin_tag_builds_expected_docker_hub_tag():
    """Confirmado contra el registry de Docker Hub (ver comentario de modulo sobre
    _WP_CORE_FALLBACK_VERSION): wordpress:5.8-php7.4-apache y wordpress:5.8-php8.2-apache existen
    de verdad como tags publicados."""
    assert wpverify._wp_core_pin_tag("wordpress:php7.4-apache") == "wordpress:5.8-php7.4-apache"
    assert wpverify._wp_core_pin_tag("wordpress:php8.2-apache") == "wordpress:5.8-php8.2-apache"


def test_wp_core_pin_tag_accepts_explicit_core_version_override():
    assert wpverify._wp_core_pin_tag("wordpress:php7.4-apache", core_version="4.9") == (
        "wordpress:4.9-php7.4-apache"
    )
