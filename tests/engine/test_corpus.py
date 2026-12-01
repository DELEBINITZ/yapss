import glob
import os

import yaml

from engine.template import TemplateError, load_templates, parse_template

ALLOWLIST = {"cve", "kev", "takeover", "exposure", "misconfig", "panel", "default-login"}

# Each class from the user's required list -> ("template", id) or ("plugin", dir).
COVERAGE = {
    "exposed_api_docs": ("template", "exposed-api-docs"),
    "open_directory_listing": ("template", "open-directory-listing"),
    "web_server_exposing_default_page": ("template", "default-web-page"),
    "misconfigured_git_repo_exposed": ("template", "git-config-exposure"),
    "webpage_secrets": ("plugin", "webpage_secrets"),
    "log4j_cve_2021_44228": ("plugin", "log4j_cve_2021_44228"),
    "citrix_rce_cve_2023_3519": ("template", "citrix-cve-2023-3519"),
    "servicenow_cve_2022_38463": ("template", "servicenow-cve-2022-38463"),
    "cve_2022_38463": ("template", "servicenow-cve-2022-38463"),
    "jenkins_cve_2022_36883": ("plugin", "jenkins_cve_2022_36883"),
    "jira_cve_2022_0540": ("template", "jira-cve-2022-0540"),
    "confluence_cve_2022_26138": ("template", "confluence-cve-2022-26138"),
    "manageengine_cve_2022_28219": ("template", "manageengine-cve-2022-28219"),
    "juniper_rce_cve_2023_36845": ("template", "juniper-cve-2023-36845"),
    "jweb_xss_cve_2022_22242": ("template", "juniper-jweb-xss-cve-2022-22242"),
    "oracle_cve_2022_21500": ("template", "oracle-cve-2022-21500"),
    "airflow_cve_2022_24288": ("template", "airflow-cve-2022-24288"),
    "adobe_cve_2023_26360": ("template", "adobe-cve-2023-26360"),
    "react2shell_2025": ("template", "nextjs-cve-2025-29927"),
    "forti_os_auth_bypass": ("template", "fortios-auth-bypass-cve-2022-40684"),
    "internal_ip_scanner": ("plugin", "internal_ip_scanner"),
    "internal_ip_exposed": ("plugin", "internal_ip_scanner"),
}


def test_all_templates_valid():
    files = glob.glob("engine/templates/**/*.yaml", recursive=True)
    assert len(files) >= 15
    for path in files:
        with open(path) as handle:
            doc = yaml.safe_load(handle)
        parse_template(doc, path)  # raises TemplateError if invalid/forbidden protocol


def test_listed_classes_present():
    ids = {t.id for t in load_templates("engine/templates")}
    for cls, (kind, ref) in COVERAGE.items():
        if kind == "template":
            assert ref in ids, "no template %r for listed class %s" % (ref, cls)
        else:
            assert os.path.isdir(os.path.join("plugins", ref)), "no plugin %r for %s" % (ref, cls)


def test_every_template_has_tag_in_allowlist():
    for t in load_templates("engine/templates"):
        assert set(t.tags) & ALLOWLIST, "%s has no allowlisted tag" % t.id
