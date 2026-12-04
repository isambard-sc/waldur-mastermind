#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["requests", "openpyxl"]
# ///
"""
Estimate how many companies use the Waldur instance, and how many node hours
on the report's offerings (default: Isambard-AI Phase 1 and Phase 2) each has
used.

Counts only users with an account on, usage on, or a project on one of the
offerings. Groups them by email domain, drops domains that are not companies (consumer
mail, universities, government, ...) using domain_overrides.csv, suffix rules
and the eduGAIN federation metadata, then adds per-user node-hour usage per
company, organisation, project and month. Writes two .xlsx workbooks with the
same layout: company domains, and non-company domains grouped by institution.
A third workbook, in the non-company layout, covers the Isambard 3 offering
with every domain kept (nothing is filtered out as a company). Emails are only
included with --include-emails.

Usage:
    python company_domain_report.py [--token TOKEN] [--base-url URL] [--output FILE]
                                     [--include-emails] [--overrides FILE] [--previous FILE]
                                     [--no-previous] [--no-edugain] [--refresh-edugain]
                                     [--no-usage] [--offering-name NAME ...] [--offering-uuid UUID ...]
                                     [--isambard3-offering-name NAME] [--isambard3-offering-uuid UUID]
                                     [--isambard3-component-type TYPE] [--no-isambard3]

The Waldur API token (staff) can also be provided via the WALDUR_TOKEN
environment variable, or entered interactively when prompted.

Example (monthly run; writes iai_company_domains_<today>.xlsx,
iai_non_company_domains_<today>.xlsx and i3_domains_<today>.xlsx, and
compares the first two with the most recent earlier dated report in the same
folder):
    WALDUR_TOKEN=abc123 uv run company_domain_report.py

How domains are classified, what each sheet and column means, where the data
comes from and the monthly review workflow are documented in
README_company_domain_report.md.
"""

import argparse
import csv
import getpass
import json
import os
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import requests
from openpyxl import Workbook, load_workbook
from openpyxl.utils import get_column_letter
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

eprint = lambda *a, **k: print(*a, **{**k, "file": sys.stderr})

DEFAULT_BASE_URL = "https://portal-api.isambard.ac.uk"

# --- Domains that don't tell you anything about "which company" ---

# Suffix rules. A domain matches if it equals one of these or is a subdomain
# of one. Second-level labels like "ac"/"gov" are handled separately below
# so that .ac.jp, .gov.au etc. are covered without listing every country.
_SUFFIX_CATEGORIES = {
    "edu": "academic",
    "gov": "government",
    "mil": "government",
    "int": "government",
    "gov.uk": "government",
    "gov.scot": "government",
    "gov.wales": "government",
    "police.uk": "government",
    "parliament.uk": "government",
    "mod.uk": "government",
    "ukri.org": "government",
    "nhs.uk": "health",
    "nhs.net": "health",
    "nhs.scot": "health",
}
_SECOND_LEVEL_CATEGORIES = {
    "ac": "academic",
    "edu": "academic",
    "gov": "government",
    "gouv": "government",
    "govt": "government",
    "mil": "government",
}

# Free/generic consumer mail providers. Not exhaustive — if the domain list
# this script prints out contains other obvious generic providers, add them
# here and re-run rather than hand-editing the output.
_GENERIC_PROVIDERS = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "hotmail.co.uk",
    "live.com",
    "live.co.uk",
    "yahoo.com",
    "yahoo.co.uk",
    "icloud.com",
    "me.com",
    "aol.com",
    "protonmail.com",
    "proton.me",
    "msn.com",
    "mail.com",
    "gmx.com",
    "gmx.de",
    "gmx.net",
    "web.de",
    "ymail.com",
    "btinternet.com",
    "btopenworld.com",
    "sky.com",
    "virginmedia.com",
    "talktalk.net",
    "fastmail.com",
    "tutanota.com",
    "zoho.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "qq.com",
    "163.com",
    "126.com",
}

OVERRIDES_PATH = Path(__file__).with_name("domain_overrides.csv")
REPORT_PREFIX = "iai_company_domains_"  # default report name: iai_company_domains_YYYY-MM-DD.xlsx
NON_COMPANY_PREFIX = "iai_non_company_domains_"  # its non-company companion: iai_non_company_domains_YYYY-MM-DD.xlsx
# Names of reports from before the iai_/i3_ prefixes; still found as the previous report.
LEGACY_PREFIXES = {"company_domains_": "non_company_domains_"}  # company prefix -> non-company prefix
OVERRIDE_CATEGORIES = {
    "company",
    "academic",
    "research",
    "government",
    "health",
    "nonprofit",
    "generic",
}

EDUGAIN_METADATA_URL = "https://mds.edugain.org/edugain-v2.xml"
EDUGAIN_CACHE_PATH = Path(__file__).with_name("edugain_scopes.json")
EDUGAIN_MAX_AGE = timedelta(days=30)

# Offerings reported on by default: their usage is added up, and their projects
# and accounts decide which users are counted.
DEFAULT_OFFERING_NAMES = ["Isambard-AI Phase 1", "Isambard-AI Phase 2"]
DEFAULT_OFFERING_NAME = "Isambard-AI Phase 2"  # verify_usage_totals.py's default
SOVEREIGN_AI_ORGANISATION = "Sovereign AI"  # organisation (Waldur customer) name
# Its projects get their own sheet in the non-company workbook, as there are
# too many for the projects sheet. Sheet names are limited to 31 characters.
BRISTOL_ORGANISATION = "University of Bristol (Isambard-AI)"
BRISTOL_SHEET = "UoB (Isambard-AI) projects"
# Isambard 3 gets a third workbook with the non-company workbook's layout, but
# with every domain in it: no domain is left out as a company, so it does not
# depend on domain_overrides.csv being complete (the overrides only label and
# group the rows).
ISAMBARD3_OFFERING_NAME = "Isambard 3"
ISAMBARD3_ORGANISATION = "University of Bristol (Isambard 3)"
ISAMBARD3_SHEET = "UoB (Isambard 3) projects"
ISAMBARD3_PREFIX = "i3_domains_"  # i3_domains_YYYY-MM-DD.xlsx
# Organisations/projects listed in a sheet cell, most-used first; the rest is
# summarised as "(+N more)" (project_count has the full number, and the projects
# sheets list every project).
LIST_LIMIT = 10
USAGE_COMPONENT_TYPE = "node"  # node hours

REQUEST_TIMEOUT = 120  # seconds per API request

# Only ask the API for the fields we use. Most serialized fields on these
# endpoints cost extra database queries per row (on /api/users/: the user's
# roles, pending email change, ...; on usages: component usage -> resource ->
# project -> customer, offering, component, ... with no select_related).
USER_FIELDS = ["uuid", "email"]
RESOURCE_FIELDS = ["project_uuid", "project_name", "customer_name", "created"]
PROJECT_FIELDS = ["uuid", "created", "start_date", "end_date"]
# Sector order on the Sector totals sheet (company first, then excluded categories).
SECTORS = ["company", "academic", "research", "government", "health", "nonprofit", "generic"]
# user_uuid rather than user_email: offering users only include user_email when
# the offering's user attribute config exposes "email" (even to staff), while
# user_uuid is always present and maps to the email via /api/users/.
OFFERING_USER_FIELDS = ["uuid", "username", "user_uuid"]
USAGE_FIELDS = [
    "uuid",
    "user",
    "username",
    "usage",
    "billing_period",
    "project_uuid",
    "project_name",
    "customer_name",
]


def domain_of(email: str) -> str | None:
    if not email or "@" not in email:
        return None
    return email.strip().lower().rsplit("@", 1)[1]


def parent_domains(domain: str):
    """Yield domain and each parent with at least two labels, most specific first.

    a.b.example.com -> a.b.example.com, b.example.com, example.com
    """
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        yield ".".join(labels[i:])


def suffix_category(domain: str) -> tuple[str, str] | None:
    labels = domain.split(".")
    for i in range(1, len(labels)):
        suffix = ".".join(labels[i:])
        if suffix in _SUFFIX_CATEGORIES:
            return _SUFFIX_CATEGORIES[suffix], f"suffix .{suffix}"
    if domain in _SUFFIX_CATEGORIES:  # e.g. ukri.org itself
        return _SUFFIX_CATEGORIES[domain], f"domain {domain}"
    # .ac.uk, .ac.jp, .edu.cn, .gov.au, .gouv.fr, ... (second-to-last label)
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL_CATEGORIES:
        return _SECOND_LEVEL_CATEGORIES[labels[-2]], f"suffix .{labels[-2]}.{labels[-1]}"
    return None


def load_overrides(path: Path) -> dict[str, dict]:
    """Read domain_overrides.csv: domain,category,same_as,note ('#' lines are comments)."""
    if not path.exists():
        eprint(f"Warning: no overrides file at {path} — continuing without it.")
        return {}
    with path.open(newline="") as f:
        lines = [line for line in f if line.strip() and not line.lstrip().startswith("#")]
    overrides = {}
    for row in csv.DictReader(lines):
        domain = (row.get("domain") or "").strip().lower()
        category = (row.get("category") or "").strip().lower()
        if not domain:
            continue
        if category not in OVERRIDE_CATEGORIES:
            sys.exit(
                f"Error: {path}: domain {domain!r} has unknown category {category!r} "
                f"(expected one of: {', '.join(sorted(OVERRIDE_CATEGORIES))})"
            )
        overrides[domain] = {
            "category": category,
            "same_as": (row.get("same_as") or "").strip().lower(),
            "note": (row.get("note") or "").strip(),
        }
    eprint(f"Loaded {len(overrides)} override(s) from {path}.")
    return overrides


def non_company_path(company_path: Path) -> Path:
    """The non-company workbook written alongside a company report (current or legacy name)."""
    for prefix, non_company_prefix in {REPORT_PREFIX: NON_COMPANY_PREFIX, **LEGACY_PREFIXES}.items():
        if company_path.name.startswith(prefix):
            return company_path.with_name(non_company_prefix + company_path.name.removeprefix(prefix))
    return company_path.with_stem(company_path.stem + "_non_company")


def isambard3_path(company_path: Path) -> Path:
    """The Isambard 3 workbook written alongside a company report."""
    if company_path.name.startswith(REPORT_PREFIX):
        return company_path.with_name(ISAMBARD3_PREFIX + company_path.name.removeprefix(REPORT_PREFIX))
    return company_path.with_stem(company_path.stem + "_isambard3")


def find_previous_report(output: Path) -> Path | None:
    """The most recent dated company report next to output, other than output itself.

    Reports with a legacy name count too; on the same date the current name wins.
    """
    dated = []
    for current, prefix in [(True, REPORT_PREFIX), *((False, p) for p in LEGACY_PREFIXES)]:
        for path in output.parent.glob(f"{prefix}????-??-??.xlsx"):
            try:
                report_date = date.fromisoformat(path.stem.removeprefix(prefix))
            except ValueError:
                continue
            if path.resolve() != output.resolve():
                dated.append((report_date, current, path))
    return max(dated)[2] if dated else None


def load_previous_report(path: Path) -> dict[str, str]:
    """{domain: category} from an earlier report and its non-company workbook, if any.

    Company domains -> "company"; Non-company domains (or the Excluded sheet of
    reports from before the split) -> its category. Domains listed in a row's
    merged_domains get that row's category.
    """
    if not path.exists():
        sys.exit(f"Error: previous report {path} not found")
    categories = {}
    for workbook_path in (path, non_company_path(path)):
        if not workbook_path.exists():
            continue
        wb = load_workbook(workbook_path, read_only=True)
        for sheet_name, fixed_category in (
            ("Company domains", "company"), ("Excluded", None), ("Non-company domains", None)
        ):
            if sheet_name not in wb.sheetnames:
                continue
            rows = wb[sheet_name].iter_rows(values_only=True)
            header = list(next(rows, ()))
            domain_col = header.index("domain")
            category_col = header.index("category") if fixed_category is None else None
            merged_col = header.index("merged_domains") if "merged_domains" in header else None
            for row in rows:
                if not row[domain_col]:
                    continue
                category = fixed_category or row[category_col]
                categories[row[domain_col]] = category
                for domain in (row[merged_col] or "").split(", ") if merged_col is not None else []:
                    if domain:
                        categories[domain] = category
        wb.close()
        eprint(f"Read previous report {workbook_path}.")
    eprint(f"Loaded {len(categories)} domain(s) from the previous report.")
    return categories


def fetch_edugain_scopes() -> list[str]:
    """Stream the eduGAIN metadata aggregate and collect every IdP's scopes."""
    md = "{urn:oasis:names:tc:SAML:2.0:metadata}"
    shibmd = "{urn:mace:shibboleth:metadata:1.0}"
    eprint(f"Downloading eduGAIN metadata from {EDUGAIN_METADATA_URL} (~100 MB) ...")
    resp = requests.get(EDUGAIN_METADATA_URL, stream=True, timeout=60)
    resp.raise_for_status()
    resp.raw.decode_content = True
    scopes = set()
    for _, el in ET.iterparse(resp.raw, events=("end",)):
        if el.tag == md + "IDPSSODescriptor":
            for scope in el.iter(shibmd + "Scope"):
                # regexp scopes are rare (a handful) and can't be suffix-matched.
                if scope.get("regexp", "false").lower() != "true" and scope.text:
                    scopes.add(scope.text.strip().lower())
        elif el.tag == md + "EntityDescriptor":
            el.clear()  # keep memory flat while streaming
    return sorted(scopes)


def load_edugain_scopes(cache_path: Path, refresh: bool) -> set[str]:
    cached = None
    if cache_path.exists():
        cached = json.loads(cache_path.read_text())
        age = datetime.now(timezone.utc) - datetime.fromisoformat(cached["fetched"])
        if not refresh and age < EDUGAIN_MAX_AGE:
            eprint(
                f"Using cached eduGAIN scopes from {cache_path} "
                f"({len(cached['scopes'])} scopes, fetched {cached['fetched'][:10]})."
            )
            return set(cached["scopes"])
    try:
        scopes = fetch_edugain_scopes()
    except (requests.RequestException, ET.ParseError) as e:
        if cached:
            eprint(f"Warning: eduGAIN refresh failed ({e}); using stale cache from {cached['fetched'][:10]}.")
            return set(cached["scopes"])
        sys.exit(f"Error: could not download eduGAIN metadata ({e}). Re-run with --no-edugain to skip it.")
    cache_path.write_text(
        json.dumps(
            {
                "source": EDUGAIN_METADATA_URL,
                "fetched": datetime.now(timezone.utc).isoformat(),
                "scopes": scopes,
            },
            indent=0,
        )
    )
    eprint(f"Extracted {len(scopes)} eduGAIN scopes; cached to {cache_path}.")
    return set(scopes)


def edugain_scope_for(domain: str, scopes: set[str]) -> str | None:
    for candidate in parent_domains(domain):
        # Guard against an over-broad scope such as "ac.uk" swallowing a whole TLD.
        first, *rest = candidate.split(".")
        if len(rest) == 1 and first in {"ac", "edu", "gov", "co", "com", "org", "net"}:
            continue
        if candidate in scopes:
            return candidate
    return None


def classify(domain: str, overrides: dict, edugain_scopes: set[str]) -> dict:
    """Return {category, matched_by, same_as, note}; category "company" means kept."""
    for candidate in parent_domains(domain):
        if candidate in overrides:
            o = overrides[candidate]
            return {
                "category": o["category"],
                "matched_by": f"override {candidate}",
                "same_as": o["same_as"] if candidate == domain else "",
                "override_same_as": o["same_as"],
                "note": o["note"],
            }
    if domain in _GENERIC_PROVIDERS:
        return {"category": "generic", "matched_by": "generic provider list"}
    hit = suffix_category(domain)
    if hit:
        return {"category": hit[0], "matched_by": hit[1]}
    scope = edugain_scope_for(domain, edugain_scopes)
    if scope:
        return {"category": "academic", "matched_by": f"eduGAIN scope {scope}"}
    return {"category": "company", "matched_by": ""}


def registrable_domain(domain: str) -> str:
    """eng.ox.ac.uk -> ox.ac.uk, andrew.cmu.edu -> cmu.edu, metoffice.gov.uk stays."""
    labels = domain.split(".")
    if len(labels) >= 3 and labels[-2] in {*_SECOND_LEVEL_CATEGORIES, "co", "org", "net", "nhs"}:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def institution_of(domain: str, c: dict) -> str:
    """Key grouping an excluded domain's rows by institution (for pivoting).

    The override's same_as if set (for aliases like gla.ac.uk -> glasgow.ac.uk),
    else the override or eduGAIN scope that matched (mail.mcgill.ca -> mcgill.ca),
    else the registrable domain (eng.ox.ac.uk -> ox.ac.uk). Generic providers
    stay as they are.
    """
    if c.get("override_same_as"):
        return c["override_same_as"]
    matched_by = c.get("matched_by", "")
    if matched_by.startswith(("override ", "eduGAIN scope ")):
        return matched_by.split()[-1]
    if c.get("category") == "generic":
        return domain
    return registrable_domain(domain)


def paginate(session, url, params=None):
    """Yield all items from a paginated Waldur API endpoint."""
    params = {**(params or {}), "page_size": 300, "page": 1}
    while True:
        resp = session.get(url, params=params, timeout=REQUEST_TIMEOUT)
        if resp.status_code == 401:
            sys.exit("Error: invalid or expired API token")
        resp.raise_for_status()
        data = resp.json()
        yield from data
        if 'rel="next"' not in resp.headers.get("Link", ""):
            break
        params["page"] += 1


def make_session(token: str) -> requests.Session:
    """API session with the token, retrying transient gateway errors on GETs."""
    session = requests.Session()
    session.headers["Authorization"] = f"Token {token}"
    # Retry transient gateway errors with backoff rather than failing a run
    # (and re-fetching everything) part-way through. Read-only GETs only.
    retry = Retry(total=3, backoff_factor=5, status_forcelist=[502, 503, 504], allowed_methods=["GET"])
    session.mount("https://", HTTPAdapter(max_retries=retry))
    session.mount("http://", HTTPAdapter(max_retries=retry))
    return session


def uuid_from_url(url: str | None) -> str | None:
    """.../marketplace-offering-users/<uuid>/ -> <uuid>"""
    if not url:
        return None
    return url.rstrip("/").rsplit("/", 1)[-1]


def resolve_offering_uuid(session, base_url: str, name: str, uuid_option: str = "--offering-uuid") -> str:
    resp = session.get(
        f"{base_url}/api/marketplace-provider-offerings/",
        # Only uuid/name: the full offering serializer is heavy (plans,
        # components, endpoints, ...).
        params={"name_exact": name, "page_size": 10, "field": ["uuid", "name"]},
        timeout=REQUEST_TIMEOUT,
    )
    if resp.status_code == 401:
        sys.exit("Error: invalid or expired API token")
    resp.raise_for_status()
    offerings = resp.json()
    if len(offerings) != 1:
        found = ", ".join(f"{o['name']} ({o['uuid']})" for o in offerings) or "none"
        sys.exit(
            f"Error: expected exactly one offering named {name!r}, found: {found}. "
            f"Pass {uuid_option} instead."
        )
    return offerings[0]["uuid"]


def fetch_offering_usage(
    session, base_url: str, offering_uuid: str, email_by_user_uuid: dict[str, str],
    component_type: str = USAGE_COMPONENT_TYPE,
):
    """Fetch an offering's users and their non-zero per-user usage of one component type.

    Returns (emails of all offering users, usage rows, unit). Each usage row
    gets an "email" key: the Waldur email of its user, resolved through the
    offering-user link (falling back to the cluster username), or None.
    """
    eprint("Fetching offering users ...")
    email_by_offering_user = {}
    email_by_username = {}
    for ou in paginate(
        session,
        f"{base_url}/api/marketplace-offering-users/",
        # Default order is by username, which is often null — not a stable
        # order to page through. created is effectively unique.
        {"offering_uuid": offering_uuid, "field": OFFERING_USER_FIELDS, "o": "created"},
    ):
        email = email_by_user_uuid.get(str(ou.get("user_uuid") or "").replace("-", ""), "")
        email_by_offering_user[ou["uuid"]] = email
        if ou.get("username"):
            email_by_username[ou["username"]] = email
    eprint(f"Fetched {len(email_by_offering_user)} offering user(s).")
    if email_by_offering_user and not any(email_by_offering_user.values()):
        eprint("Warning: no offering user could be matched to a Waldur user's email.")

    usage_url = f"{base_url}/api/marketplace-component-user-usages/"
    usage_filter = {"offering_uuid": offering_uuid, "type": component_type}
    # The unit is a property of the component, so one row is enough to read it;
    # the same response's X-Result-Count is used below to check completeness.
    resp = session.get(
        usage_url, params={**usage_filter, "field": "measured_unit", "page_size": 1}, timeout=REQUEST_TIMEOUT
    )
    resp.raise_for_status()
    sample = resp.json()
    unit = (sample[0].get("measured_unit") if sample else None) or "hours"
    expected = int(resp.headers.get("X-Result-Count", -1))

    eprint(f"Fetching per-user '{component_type}' usage (this can take a minute) ...")
    # The default order (by component usage date) has many ties and the
    # current month's dates change as usage is reported, so rows could shift
    # between pages mid-run. Billing period + username doesn't change and puts
    # newly added rows at the end; uuid de-duplication covers the rare ties.
    seen = set()
    rows = []
    for r in paginate(
        session, usage_url, {**usage_filter, "field": USAGE_FIELDS, "o": "component_usage__billing_period,username"}
    ):
        if r["uuid"] in seen:
            continue
        seen.add(r["uuid"])
        r["usage"] = Decimal(str(r.get("usage") or 0))
        if r["usage"] == 0:
            continue  # zero rows would otherwise count a user as active that month
        r["email"] = email_by_offering_user.get(uuid_from_url(r.get("user"))) or email_by_username.get(
            r.get("username")
        )
        rows.append(r)
    eprint(f"Fetched {len(seen)} usage row(s), {len(rows)} non-zero.")
    if expected >= 0 and len(seen) < expected:
        eprint(
            f"Warning: expected {expected} usage rows but received {len(seen)} — rows may have "
            f"shifted between pages while fetching. Re-run if the totals matter."
        )
    return {e for e in email_by_offering_user.values() if e}, rows, unit


def fetch_project_dates(session, base_url: str) -> dict[str, dict]:
    """project_uuid -> {created, start_date, end_date}, including ended (soft-deleted) projects."""
    eprint("Fetching project dates ...")
    dates = {}
    for p in paginate(
        session,
        f"{base_url}/api/projects/",
        # include_terminated: projects are soft-deleted once their end date
        # (plus grace period) has passed and nothing is left running.
        {"include_terminated": "true", "field": PROJECT_FIELDS},
    ):
        dates[p["uuid"]] = {
            k: date.fromisoformat(p[k]) if p.get(k) else None for k in ("start_date", "end_date")
        }
        # created is a timestamp; the date is enough for the report.
        dates[p["uuid"]]["created"] = datetime.fromisoformat(p["created"]).date() if p.get("created") else None
    eprint(f"Fetched dates for {len(dates)} project(s).")
    return dates


def fetch_offering_projects(session, base_url: str, offering_uuid: str) -> dict[str, dict]:
    """Projects with a resource on the offering: project_uuid -> {project, organisation}."""
    eprint("Fetching the offering's resources ...")
    projects = {}
    for r in paginate(
        session,
        f"{base_url}/api/marketplace-resources/",
        {"offering_uuid": offering_uuid, "field": RESOURCE_FIELDS, "o": "created"},
    ):
        if r.get("project_uuid"):
            created = datetime.fromisoformat(r["created"]) if r.get("created") else None
            known = projects.get(r["project_uuid"])
            if known and known["first_created"] and (created is None or known["first_created"] <= created):
                created = known["first_created"]
            projects[r["project_uuid"]] = {
                "project": r.get("project_name") or "",
                "organisation": r.get("customer_name") or "",
                "first_created": created,
            }
    eprint(f"Found {len(projects)} project(s) with a resource on the offering.")
    return projects


def fetch_project_members(session, base_url: str) -> list[dict]:
    """Project memberships, current and revoked: [{user_uuid, project_uuid, is_active, ended}].

    show_inactive=true (staff only) adds revoked roles; ended is the role's
    expiration_time, which revoking also sets. A server without show_inactive
    just returns the current roles. The serializer doesn't support field
    restriction, so this is the heavier of the membership requests — one pass
    over all project roles.
    """
    eprint("Fetching project memberships (current and revoked) ...")
    members = []
    for p in paginate(
        session,
        f"{base_url}/api/user-permissions/",
        {"scope_type": "project", "show_inactive": "true", "o": "created"},
    ):
        if p.get("user_uuid") and p.get("scope_uuid"):
            members.append({
                "user_uuid": str(p["user_uuid"]).replace("-", ""),
                "project_uuid": str(p["scope_uuid"]).replace("-", ""),
                "is_active": p.get("is_active", True) is not False,
                "ended": datetime.fromisoformat(p["expiration_time"]) if p.get("expiration_time") else None,
            })
    active = sum(1 for m in members if m["is_active"])
    eprint(f"Fetched {len(members)} project membership(s): {active} current, {len(members) - active} revoked.")
    return members


def months_with_usage(hours_by_month: dict) -> list[str]:
    return sorted(m for m, h in hours_by_month.items() if h > 0)


@dataclass
class OfferingSet:
    """What a workbook's usage comes from: one or more offerings' accounts, usage, projects and members."""

    labels: list[str]  # offering labels, in the order given; used for the offering columns
    component_type: str  # usage component added up (node -> node hours)
    unit: str
    access_emails: set[str]  # emails with an account (offering user) on one of the offerings
    usage_rows: list[dict]  # non-zero per-user usage rows, each with "email" and "offering" keys
    projects: dict[str, dict]  # project_uuid -> {project, organisation, first_created, offerings}
    memberships: list[dict]  # counted current and past memberships of those projects
    counted_emails: set[str]  # the users counted in the workbook (see "Who is counted")

    @property
    def hours_col(self) -> str:
        return f"{self.component_type}_{self.unit}"


def collect_offerings(
    session, base_url: str, offerings: list[tuple[str, str]], email_by_user_uuid: dict[str, str],
    members: list[dict], component_type: str = USAGE_COMPONENT_TYPE,
) -> OfferingSet:
    """Fetch the accounts, usage and projects of offerings [(uuid, label)], and pick out their members.

    members: every project membership (fetch_project_members). Only users with an
    account on one of the offerings, usage on it, or a (current or qualifying
    past) membership of a project with a resource on it are counted.
    """
    labels = []
    access_emails = set()
    usage_rows = []
    unit = None
    projects = {}
    for offering_uuid, label in offerings:
        labels.append(label)
        eprint(f"\nOffering: {label} ({offering_uuid})")
        emails, rows, offering_unit = fetch_offering_usage(
            session, base_url, offering_uuid, email_by_user_uuid, component_type
        )
        if unit and offering_unit != unit:
            eprint(f"Warning: {label} measures {component_type} in {offering_unit}, not {unit}; adding them anyway.")
        unit = unit or offering_unit
        access_emails |= emails
        for r in rows:
            r["offering"] = label
        usage_rows += rows
        for project_uuid, p in fetch_offering_projects(session, base_url, offering_uuid).items():
            known = projects.setdefault(project_uuid, {**p, "offerings": set()})
            known["offerings"].add(label)
            if p["first_created"] and (known["first_created"] is None or p["first_created"] < known["first_created"]):
                known["first_created"] = p["first_created"]
    memberships = []
    for m in members:
        project = projects.get(m["project_uuid"])
        if project is None:
            continue
        # A revoked role only counts if it outlived the project's first
        # resource on the offerings, i.e. the user was a member while the
        # project had access to one.
        if (
            not m["is_active"]
            and m["ended"] is not None
            and project["first_created"] is not None
            and m["ended"] < project["first_created"]
        ):
            continue
        memberships.append(m)
    counted_emails = (
        access_emails
        | {r["email"] for r in usage_rows if r["email"]}
        | {email for m in memberships if (email := email_by_user_uuid.get(m["user_uuid"]))}
    )
    return OfferingSet(
        labels, component_type, unit or "hours", access_emails, usage_rows, projects, memberships, counted_emails
    )


def users_by_domain(all_users: list[dict], counted_emails: set[str] | None):
    """(domain -> emails, users without a usable email, users not counted).

    Every user with an email is kept if counted_emails is None.
    """
    domain_users = defaultdict(list)
    no_email = 0
    not_counted = 0
    for u in all_users:
        email = u.get("email") or ""
        domain = domain_of(email)
        if domain is None:
            no_email += 1
            continue
        if counted_emails is not None and email not in counted_emails:
            not_counted += 1
            continue
        domain_users[domain].append(email)
    return domain_users, no_email, not_counted


def unmatched_rows(s: OfferingSet) -> list[dict]:
    """Usage rows whose user could not be resolved to an email."""
    return [r for r in s.usage_rows if not domain_of(r["email"] or "")]


def per_offering(leaf):
    """key -> offering -> month -> leaf()"""
    return defaultdict(lambda: defaultdict(lambda: defaultdict(leaf)))


def new_project():
    """A project as listed against one key (company or institution).

    Project/organisation names, month -> hours (all offerings), offering ->
    month -> hours, offering -> emails with usage, emails of current and former
    members, and the offerings the project has a resource on or usage for.
    """
    return {
        "uuid": None, "organisation": "", "project": "", "hours": defaultdict(Decimal),
        "offering_hours": defaultdict(lambda: defaultdict(Decimal)), "offering_users": defaultdict(set),
        "users": set(), "members": set(), "former_members": set(), "offerings": set(),
    }


def project_order(p):
    """Projects (and their organisations) by the hours recorded against them, then by name."""
    return (-sum(p["hours"].values(), Decimal(0)), p["organisation"], p["project"])


@dataclass
class Usage:
    """An OfferingSet's accounts, usage and memberships, grouped by key (company or institution)."""

    access: dict  # key -> emails with an account on an offering
    hours: dict  # key -> offering -> month -> hours
    month_users: dict  # key -> offering -> month -> emails with usage
    projects: dict  # (key, project_uuid) -> new_project()

    def __post_init__(self):
        self.total_hours = {
            k: sum((h for months in o.values() for h in months.values()), Decimal(0)) for k, o in self.hours.items()
        }
        self.projects_by_key = defaultdict(list)  # key -> its projects, most-used first
        for (key, _), p in sorted(self.projects.items(), key=lambda kv: project_order(kv[1])):
            self.projects_by_key[key].append(p)

    def keys(self) -> set[str]:
        return {*self.access, *self.hours, *(k for k, _ in self.projects)}


def aggregate_usage(s: OfferingSet, key_of, email_by_user_uuid: dict[str, str]) -> Usage:
    """Group s's accounts, usage and memberships by key_of(email); emails it maps to None are left out."""
    access = defaultdict(set)
    hours = per_offering(Decimal)
    month_users = per_offering(set)
    projects = defaultdict(new_project)

    def project_entry(key, project_uuid):
        p = projects[(key, project_uuid)]
        p["uuid"] = project_uuid
        known = s.projects.get(project_uuid)
        if known:
            p["project"] = p["project"] or known["project"]
            p["organisation"] = p["organisation"] or known["organisation"]
            p["offerings"] |= known["offerings"]
        return p

    for email in s.access_emails:
        if key := key_of(email):
            access[key].add(email)
    for r in s.usage_rows:
        if not (key := key_of(r["email"])):
            continue
        month = (r.get("billing_period") or "")[:7]  # YYYY-MM
        hours[key][r["offering"]][month] += r["usage"]
        month_users[key][r["offering"]][month].add(r["email"])
        p = project_entry(key, r.get("project_uuid"))
        p["organisation"] = r.get("customer_name") or p["organisation"]
        p["project"] = r.get("project_name") or p["project"]
        p["offerings"].add(r["offering"])
        p["hours"][month] += r["usage"]
        p["offering_hours"][r["offering"]][month] += r["usage"]
        p["users"].add(r["email"])
        p["offering_users"][r["offering"]].add(r["email"])
    for m in s.memberships:
        email = email_by_user_uuid.get(m["user_uuid"])
        if key := key_of(email):
            p = project_entry(key, m["project_uuid"])
            p["members" if m["is_active"] else "former_members"].add(email)
    return Usage(access, hours, month_users, projects)


def group_institutions(rows) -> dict[str, dict]:
    """Group (domain, emails, classification) rows by institution (see institution_of).

    An institution's category is that of its domains (by user count, should
    they ever differ).
    """
    institutions = defaultdict(lambda: {"emails": [], "merged": [], "notes": [], "matched_by": [], "domains": []})
    for domain, emails, c in sorted(rows, key=lambda r: r[0]):
        key = institution_of(domain, c)
        inst = institutions[key]
        inst["emails"].extend(emails)
        inst["domains"].append((domain, c, len(emails)))
        if domain != key:
            inst["merged"].append(domain)
        for field, value in (("notes", c.get("note")), ("matched_by", c["matched_by"])):
            if value and value not in inst[field]:
                inst[field].append(value)
    for inst in institutions.values():
        users_by_category = defaultdict(int)
        for _, c, n in inst["domains"]:
            users_by_category[c["category"]] += n
        inst["category"] = min(users_by_category, key=lambda cat: (-users_by_category[cat], cat))
    return institutions


def main():
    parser = argparse.ArgumentParser(
        description="Estimate the number of distinct companies that have used the system, "
        "grouping all known users (active and expired) by email domain."
    )
    parser.add_argument("--token", help="Waldur API token (or set WALDUR_TOKEN env variable)")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("WALDUR_BASE_URL", DEFAULT_BASE_URL),
        help=f"Waldur API base URL (default: {DEFAULT_BASE_URL}, or WALDUR_BASE_URL env var)",
    )
    parser.add_argument(
        "--output",
        help=f"Path to write the company .xlsx report to (default: {REPORT_PREFIX}YYYY-MM-DD.xlsx, today's date); "
        f"the non-company and Isambard 3 workbooks go next to it ({NON_COMPANY_PREFIX}YYYY-MM-DD.xlsx and "
        f"{ISAMBARD3_PREFIX}YYYY-MM-DD.xlsx, or <name>_non_company.xlsx and <name>_isambard3.xlsx)",
    )
    parser.add_argument(
        "--include-emails",
        action="store_true",
        help="Include the individual email addresses in the report "
        "(omitted by default, only domains and user counts are written)",
    )
    parser.add_argument(
        "--overrides",
        type=Path,
        default=OVERRIDES_PATH,
        help=f"CSV of manual domain decisions (default: {OVERRIDES_PATH.name} next to this script)",
    )
    parser.add_argument(
        "--previous",
        type=Path,
        help="Earlier company report to compare with for the 'new' column; its non-company workbook is read "
        f"too if it exists (default: the most recent earlier {REPORT_PREFIX}YYYY-MM-DD.xlsx, or older "
        f"{', '.join(LEGACY_PREFIXES)}YYYY-MM-DD.xlsx, next to the output)",
    )
    parser.add_argument(
        "--no-previous",
        action="store_true",
        help="Don't compare with a previous report (no 'new' column)",
    )
    parser.add_argument(
        "--no-edugain",
        action="store_true",
        help="Don't use eduGAIN identity-provider scopes to detect universities/research institutes",
    )
    parser.add_argument(
        "--refresh-edugain",
        action="store_true",
        help=f"Re-download the eduGAIN metadata even if {EDUGAIN_CACHE_PATH.name} is recent",
    )
    parser.add_argument(
        "--no-usage",
        action="store_true",
        help="Skip node-hour usage and project data (fewer API requests; domain list of every user on Waldur)",
    )
    parser.add_argument(
        "--offering-name",
        action="append",
        help="Exact name of an offering to report on; repeat for several "
        f"(default: {', '.join(repr(n) for n in DEFAULT_OFFERING_NAMES)})",
    )
    parser.add_argument(
        "--offering-uuid",
        action="append",
        help="Offering UUID (skips the name lookup); repeat for several. "
        "Given --offering-name or --offering-uuid, only those offerings are used.",
    )
    parser.add_argument(
        "--isambard3-offering-name",
        default=ISAMBARD3_OFFERING_NAME,
        help=f"Exact name of the offering for the Isambard 3 workbook (default: {ISAMBARD3_OFFERING_NAME!r})",
    )
    parser.add_argument(
        "--isambard3-offering-uuid",
        help="UUID of the offering for the Isambard 3 workbook (skips the name lookup)",
    )
    parser.add_argument(
        "--isambard3-component-type",
        default=USAGE_COMPONENT_TYPE,
        help=f"Usage component type added up for Isambard 3 (default: {USAGE_COMPONENT_TYPE!r})",
    )
    parser.add_argument(
        "--no-isambard3",
        action="store_true",
        help=f"Don't write the Isambard 3 workbook ({ISAMBARD3_PREFIX}YYYY-MM-DD.xlsx); also skipped with --no-usage",
    )
    args = parser.parse_args()

    overrides = load_overrides(args.overrides)
    args.output = Path(args.output or f"{REPORT_PREFIX}{date.today().isoformat()}.xlsx")
    non_company_output = non_company_path(args.output)
    isambard3_output = isambard3_path(args.output)
    if args.no_previous:
        args.previous = None
    elif args.previous is None:
        args.previous = find_previous_report(args.output)
        if args.previous:
            eprint(f"Comparing with previous report {args.previous} (override with --previous / --no-previous).")
    previous = load_previous_report(args.previous) if args.previous else None
    edugain_scopes = set() if args.no_edugain else load_edugain_scopes(EDUGAIN_CACHE_PATH, args.refresh_edugain)

    token = args.token or os.environ.get("WALDUR_TOKEN")
    if not token:
        token = getpass.getpass("Enter your Waldur API token: ").strip()
    if not token:
        sys.exit("Error: Waldur API token is required")

    session = make_session(token)
    base_url = args.base_url.rstrip("/")

    usage_enabled = not args.no_usage
    isambard3_enabled = usage_enabled and not args.no_isambard3
    current_month = date.today().strftime("%Y-%m")
    # Offering names are looked up first, so a wrong name fails before the slow fetches.
    if usage_enabled:
        offerings = [(uuid, uuid) for uuid in args.offering_uuid or []]
        names = args.offering_name or ([] if args.offering_uuid else DEFAULT_OFFERING_NAMES)
        offerings += [(resolve_offering_uuid(session, base_url, name), name) for name in names]
    if isambard3_enabled:
        if args.isambard3_offering_uuid:
            isambard3_offering = (args.isambard3_offering_uuid, args.isambard3_offering_uuid)
        else:
            isambard3_offering = (
                resolve_offering_uuid(session, base_url, args.isambard3_offering_name, "--isambard3-offering-uuid"),
                args.isambard3_offering_name,
            )

    # --- Step 1: pull every user the system knows about ---
    # /api/users/ is backed by User.all_objects for staff/support callers (see
    # UserViewSet.get_queryset in waldur_core/structure/views.py), so it is
    # unfiltered by is_active by default and needs no separate "expired users"
    # query: a user whose project/customer role has been revoked or expired
    # still has a User row and still shows up here.
    eprint(f"Fetching all users from {base_url}/api/users/ ...")
    all_users = list(paginate(session, f"{base_url}/api/users/", {"field": USER_FIELDS}))
    eprint(f"Fetched {len(all_users)} user(s).")
    email_by_user_uuid = {u["uuid"]: u.get("email") or "" for u in all_users if u.get("uuid")}

    # --- Step 2: the offerings' accounts, usage, projects and members ---
    # Only users with an account on one of the offerings, usage on it, or a
    # (current or qualifying past) membership of a project with a resource on
    # it are counted anywhere in the report. Without usage data (--no-usage)
    # there is nothing to tell them apart, so every user is counted. Projects
    # and memberships are fetched once and shared with the Isambard 3 workbook.
    ai = None  # the company and non-company workbooks' offerings
    isambard3 = None
    project_dates = {}
    if usage_enabled:
        project_dates = fetch_project_dates(session, base_url)
        members = fetch_project_members(session, base_url)
        ai = collect_offerings(session, base_url, offerings, email_by_user_uuid, members)
        if isambard3_enabled:
            isambard3 = collect_offerings(
                session, base_url, [isambard3_offering], email_by_user_uuid, members, args.isambard3_component_type
            )

    domain_users, no_email, not_counted = users_by_domain(all_users, ai.counted_emails if ai else None)
    eprint("")
    if no_email:
        eprint(f"({no_email} user(s) had no usable email address — skipped.)")
    if usage_enabled:
        eprint(
            f"Counting {sum(len(e) for e in domain_users.values())} user(s) with an account on, usage on, or a "
            f"project on {' / '.join(ai.labels)}; leaving out {not_counted} user(s) with none of these."
        )

    # --- Step 3: classify every domain; merge same_as aliases into one company ---
    companies = defaultdict(lambda: {"emails": [], "merged": [], "notes": []})
    excluded_rows = []
    classification = {}
    for domain, emails in domain_users.items():
        c = classification[domain] = classify(domain, overrides, edugain_scopes)
        if c["category"] == "company":
            company = companies[c.get("same_as") or domain]
            company["emails"].extend(emails)
            if c.get("same_as"):
                company["merged"].append(domain)
            if c.get("note"):
                company["notes"].append(c["note"])
        else:
            excluded_rows.append((domain, emails, c))

    by_category = defaultdict(int)
    by_layer = defaultdict(int)
    for _, _, c in excluded_rows:
        by_category[c["category"]] += 1
        by_layer[c["matched_by"].split()[0]] += 1

    eprint(f"\nTotal distinct email domains of counted users: {len(domain_users)}")
    eprint(f"  excluded: {len(excluded_rows)}")
    for category, n in sorted(by_category.items(), key=lambda kv: -kv[1]):
        eprint(f"    {category}: {n}")
    eprint("  excluded, by what matched:")
    for layer, n in sorted(by_layer.items(), key=lambda kv: -kv[1]):
        eprint(f"    {layer}: {n}")
    if args.no_edugain:
        eprint("    (eduGAIN layer disabled with --no-edugain)")
    merged = sum(len(c["merged"]) for c in companies.values())
    eprint(f"  => candidate companies: {len(companies)}" + (f" ({merged} alias domain(s) merged)" if merged else ""))

    generic_user_total = sum(len(e) for _, e, c in excluded_rows if c["category"] == "generic")
    if generic_user_total:
        eprint(
            f"\nNote: {generic_user_total} counted user(s) are on generic providers "
            f"(e.g. a company contact who used personal Gmail) and are excluded "
            f"from the domain-distinct count — see {non_company_output} "
            f"if you want to hand-attribute any of them to a company."
        )

    def classification_of(domain: str) -> dict:
        if domain not in classification:  # e.g. a user not counted above — classify anyway
            classification[domain] = classify(domain, overrides, edugain_scopes)
        return classification[domain]

    def classified(email: str | None) -> tuple[str, dict] | None:
        """(domain, classification) for an email, or None without a usable domain."""
        domain = domain_of(email or "")
        return None if domain is None else (domain, classification_of(domain))

    def sector_totals(s: OfferingSet) -> dict:
        """Per sector and offering: hours; per sector: domains and users with usage.

        Companies are keyed by company (aliases merged), excluded domains by domain.
        """
        sector_hours = defaultdict(lambda: defaultdict(Decimal))
        sector_domains = defaultdict(set)
        sector_users = defaultdict(set)
        offering_hours = defaultdict(Decimal)  # offering -> all hours
        unmatched_hours = defaultdict(Decimal)  # offering -> unmatched hours
        for r in s.usage_rows:
            offering_hours[r["offering"]] += r["usage"]
            hit = classified(r["email"])
            if hit is None:
                unmatched_hours[r["offering"]] += r["usage"]
                continue
            domain, c = hit
            sector = c["category"]
            sector_hours[sector][r["offering"]] += r["usage"]
            sector_domains[sector].add((c.get("same_as") or domain) if sector == "company" else domain)
            sector_users[sector].add(r["email"])
        return {
            "hours": sector_hours, "domains": sector_domains, "users": sector_users,
            "offering_hours": offering_hours, "unmatched_hours": unmatched_hours,
            "all_hours": sum(offering_hours.values(), Decimal(0)),
        }

    # --- Step 4: node-hour usage per company and institution, per offering ---
    # Excluded (non-company) domains are keyed by institution (see
    # institution_of) the way same_as aliases are merged into one company.
    company_usage = excluded_usage = Usage({}, {}, {}, {})
    unmatched = []
    if usage_enabled:
        excluded_seen = set()  # excluded domains met through the offerings

        def company_of(email: str | None) -> str | None:
            """Company key for an email, or None if it isn't a company domain."""
            hit = classified(email)
            if hit and hit[1]["category"] == "company":
                return hit[1].get("same_as") or hit[0]
            return None

        def excluded_of(email: str | None) -> str | None:
            """Institution key for an email whose domain is excluded (not a company)."""
            hit = classified(email)
            if hit and hit[1]["category"] != "company":
                excluded_seen.add(hit[0])
                return institution_of(*hit)
            return None

        company_usage = aggregate_usage(ai, company_of, email_by_user_uuid)
        excluded_usage = aggregate_usage(ai, excluded_of, email_by_user_uuid)
        unmatched = unmatched_rows(ai)

        # A domain found only through the offerings (user missing from
        # /api/users/) still gets a row, with user_count 0.
        for company in company_usage.keys():
            companies.setdefault(company, companies.default_factory())
        listed = {domain for domain, _, _ in excluded_rows}
        for domain in sorted(excluded_seen - listed):
            excluded_rows.append((domain, [], classification[domain]))

        ai_sectors = sector_totals(ai)

    # Non-company domains grouped by institution.
    institutions = group_institutions(excluded_rows)

    eprint(f"\n=== Summary ===")
    eprint(f"Domain-distinct company count: {len(companies)}")
    eprint(f"Non-company institutions: {len(institutions)} (from {len(excluded_rows)} domain(s))")

    def review_status(domain: str, category: str) -> str:
        """'' if unchanged since the previous report or decided by an override, else 'yes' / 'changed (...)'."""
        if previous is None or any(d in overrides for d in parent_domains(domain)):
            return ""
        if domain not in previous:
            return "yes"
        if previous[domain] != category:
            return f"changed (was {previous[domain]})"
        return ""

    new_header = ["new"] if previous is not None else []
    new_width = [16] if previous is not None else []
    if usage_enabled:
        company_hours = company_usage.total_hours
        institution_hours = excluded_usage.total_hours
        company_total = sum(company_hours.values(), Decimal(0))
        non_company_total = sum(institution_hours.values(), Decimal(0))
        unmatched_total = sum(ai_sectors["unmatched_hours"].values(), Decimal(0))
        hours_label = f"{ai.component_type} {ai.unit}"
        eprint(f"Companies with an account on the offerings: {len(company_usage.access)}")
        eprint(f"Companies with usage on the offerings: {sum(1 for h in company_hours.values() if h > 0)}")
        eprint(f"Company {hours_label}: {company_total:,.2f}")
        eprint(f"Non-company {hours_label} (academic, government, ...): {non_company_total:,.2f}")
        for label in ai.labels:
            eprint(f"{label} {hours_label}: {ai_sectors['offering_hours'][label]:,.2f}")
        eprint(
            f"All {hours_label}: {ai_sectors['all_hours']:,.2f} "
            f"(= company + non-company + unmatched: {company_total + non_company_total + unmatched_total:,.2f})"
        )
        if unmatched:
            eprint(
                f"Unmatched: {len(unmatched)} usage row(s), {unmatched_total:,.2f} {ai.unit} — "
                f"no email could be found for the user; see the 'Unmatched usage' sheet."
            )
        if any((r.get("billing_period") or "").startswith(current_month) for r in ai.usage_rows):
            eprint(f"Note: {current_month} is the current month and still accumulating usage.")

    # --- Output: the company and non-company workbooks share one layout, and
    # the Isambard 3 workbook uses the non-company one ---
    # Domain sheets are sorted by user_count desc so the biggest,
    # most-obviously-real entries are at the top and the single-user long tail
    # (most likely to contain the false positives/negatives called out above)
    # is at the bottom where it's easiest to eyeball in one pass.

    def usage_header(s: OfferingSet) -> list[str]:
        return [s.hours_col, "first_project_added", "first_usage_month", "last_usage_month", "active_months",
                "users_with_access", "users_with_usage", "organisations", "project_count", "projects"]

    usage_widths = [16, 20, 18, 18, 14, 18, 17, 50, 14, 60]

    def capped(items: list[str]) -> str:
        """The first LIST_LIMIT items (most-used first), then '(+N more)'."""
        shown = ", ".join(items[:LIST_LIMIT])
        return shown + (f" (+{len(items) - LIST_LIMIT} more)" if len(items) > LIST_LIMIT else "")

    def usage_cells(access_emails: set, projects: list) -> list:
        """The usage columns, computed from the given projects only."""
        hours_by_month = defaultdict(Decimal)
        for p in projects:
            for month, h in p["hours"].items():
                hours_by_month[month] += h
        used = months_with_usage(hours_by_month)
        added = [d for p in projects if (d := project_dates.get(p["uuid"], {}).get("created"))]
        return [
            float(sum(hours_by_month.values(), Decimal(0))),
            min(added, default=None),
            used[0] if used else None,
            used[-1] if used else None,
            len(used),
            len(access_emails),
            len(set().union(*(p["users"] for p in projects))),
            capped(list(dict.fromkeys(p["organisation"] for p in projects))),
            len(projects),
            capped([p["project"] for p in projects]),
        ]

    def write_domain_sheet(sheet, s, rows, lead_header, lead_widths, tail_header, tail_widths, review=True):
        """Shared layout of the domain sheets (Company domains, Non-company domains, Domains).

        domain, [new], <lead columns>, user_count, <usage columns>, <tail columns>, [emails].
        rows: (domain, new cell, lead cells, emails, access emails, projects, tail cells),
        written in the given order; usage columns (only with an OfferingSet s) are
        computed from the projects only. The new column needs review and a previous report.
        """
        with_new = review and bool(new_header)
        sheet.append(
            ["domain", *(new_header if with_new else []), *lead_header, "user_count"]
            + (usage_header(s) if s else []) + tail_header
            + (["emails"] if args.include_emails else [])
        )
        for domain, new_cell, lead, emails, access_emails, projects, tail in rows:
            row = [domain, *([new_cell] if with_new else []), *lead, len(emails)]
            if s:
                row += usage_cells(access_emails, projects)
            row += tail
            if args.include_emails:
                row.append(", ".join(sorted(emails)))
            sheet.append(row)
        widths = (
            [30, *(new_width if with_new else []), *lead_widths, 12] + (usage_widths if s else []) + tail_widths
            + ([80] if args.include_emails else [])
        )
        for i, width in enumerate(widths):
            sheet.column_dimensions[get_column_letter(i + 1)].width = width

    def company_rows():
        return [
            (d, review_status(d, "company"), [], c["emails"], company_usage.access.get(d, set()),
             company_usage.projects_by_key[d], [", ".join(sorted(c["merged"])), "; ".join(c["notes"])])
            for d, c in sorted(companies.items(), key=lambda kv: (-len(kv[1]["emails"]), kv[0]))
        ]

    def institution_review(inst) -> str:
        """The new cell for an institution: its domains' review status, naming
        the domains when only some of them are new or changed."""
        flagged = [(d, status) for d, c, _ in inst["domains"] if (status := review_status(d, c["category"]))]
        if flagged and len(flagged) == len(inst["domains"]) and len({status for _, status in flagged}) == 1:
            return flagged[0][1]
        return "; ".join(f"{d}: {status}" for d, status in flagged)

    def institution_rows(institutions_, usage, review=True):
        return [
            (key, institution_review(inst) if review else "", [inst["category"]], inst["emails"],
             usage.access.get(key, set()), usage.projects_by_key[key],
             [", ".join(sorted(inst["merged"])), "; ".join(inst["matched_by"]), "; ".join(inst["notes"])])
            for key, inst in sorted(
                institutions_.items(), key=lambda kv: (kv[1]["category"], -len(kv[1]["emails"]), kv[0])
            )
        ]

    def write_monthly_sheet(sheet, s, entity, usage):
        sheet.append([entity, "offering", "month", s.hours_col, "users", "partial_month"])
        for key in sorted(usage.hours, key=lambda k: (-usage.total_hours[k], k)):
            for offering in [o for o in s.labels if o in usage.hours[key]]:
                for month in sorted(usage.hours[key][offering]):
                    sheet.append([
                        key,
                        offering,
                        month,
                        float(usage.hours[key][offering][month]),
                        len(usage.month_users[key][offering][month]),
                        "yes" if month == current_month else "",
                    ])
        for col, width in zip("ABCDEF", (30, 22, 10, 16, 8, 14)):
            sheet.column_dimensions[col].width = width

    def write_by_month_sheet(sheet, s, entities, usage):
        """Per month, across all entities and offerings."""
        hours_, month_users_ = usage.hours, usage.month_users
        sheet.append(["month", s.hours_col, f"{entities}_active", "users_active", "partial_month"])
        months = sorted({m for o in hours_.values() for months in o.values() for m in months})
        for month in months:
            month_hours = {k: sum((o[month] for o in hours_[k].values() if month in o), Decimal(0)) for k in hours_}
            active = [k for k, h in month_hours.items() if h > 0]
            sheet.append([
                month,
                float(sum(month_hours.values(), Decimal(0))),
                len(active),
                len(set().union(*(u[month] for k in active for u in month_users_[k].values() if month in u))),
                "yes" if month == current_month else "",
            ])
        for col, width in zip("ABCDE", (10, 16, 22, 14, 14)):
            sheet.column_dimensions[col].width = width

    def write_projects_sheet(sheet, s, entity, usage, keep=lambda p: True):
        """One row per entity per offering project per offering, for the projects keep() accepts.

        Hours, users with usage and usage months are the offering's; members are
        project-wide. An entity gets a row for each offering it used in the
        project, or, without usage there, for each offering the project has.
        """
        sheet.append([
            entity, "offering", "organisation", "project", "project_start_date", "project_end_date", s.hours_col,
            "users_with_usage", "current_members", "former_members", "first_usage_month", "last_usage_month",
        ])
        written = 0
        projects_by = usage.projects_by_key
        for key in sorted(projects_by, key=lambda k: (-usage.total_hours.get(k, 0), k)):
            for p in projects_by[key]:
                if not keep(p):
                    continue
                used_offerings = {o for o, months in p["offering_hours"].items() if any(months.values())}
                for offering in [o for o in s.labels if o in (used_offerings or p["offerings"])]:
                    used = months_with_usage(p["offering_hours"][offering])
                    sheet.append([
                        key,
                        offering,
                        p["organisation"],
                        p["project"],
                        project_dates.get(p["uuid"], {}).get("start_date"),
                        project_dates.get(p["uuid"], {}).get("end_date"),
                        float(sum(p["offering_hours"][offering].values(), Decimal(0))),
                        len(p["offering_users"][offering]),
                        len(p["members"]),
                        len(p["former_members"] - p["members"]),
                        used[0] if used else None,
                        used[-1] if used else None,
                    ])
                    written += 1
        for col, width in zip("ABCDEFGHIJKL", (30, 22, 40, 40, 18, 18, 16, 16, 16, 16, 18, 18)):
            sheet.column_dimensions[col].width = width
        return written

    def write_unmatched_sheet(sheet, s, unmatched_):
        sheet.append(
            ["month", "offering", s.hours_col, "organisation", "project"] + (["username"] if args.include_emails else [])
        )
        for r in sorted(unmatched_, key=lambda r: (r.get("billing_period") or "", r["offering"], r.get("project_name") or "")):
            row = [
                (r.get("billing_period") or "")[:7], r["offering"], float(r["usage"]),
                r.get("customer_name"), r.get("project_name"),
            ]
            if args.include_emails:
                row.append(r.get("username"))
            sheet.append(row)
        for col, width in zip("ABCDEF", (10, 22, 16, 40, 40, 30)):
            sheet.column_dimensions[col].width = width

    def write_sector_totals_sheet(sheet, s, sectors):
        """Hours per sector, per offering and in total, with each sector's share of the total."""
        hours_col = s.hours_col
        sheet.append(
            ["sector", *(f"{hours_col} ({o})" for o in s.labels), hours_col,
             "share_of_per_user_total", "domains_with_usage", "users_with_usage"]
        )

        def share(h):
            return round(float(h / sectors["all_hours"]), 4) if sectors["all_hours"] else None

        def hours_cells(by_offering):
            total = sum(by_offering.values(), Decimal(0))
            return [*(float(by_offering.get(o, Decimal(0))) for o in s.labels), float(total), share(total)]

        for sector in SECTORS:
            sheet.append([
                sector, *hours_cells(sectors["hours"][sector]),
                len(sectors["domains"][sector]), len(sectors["users"][sector]),
            ])
        sheet.append(["unmatched (no email)", *hours_cells(sectors["unmatched_hours"]), None, None])
        sheet.append(["TOTAL (per-user usage)", *hours_cells(sectors["offering_hours"]), None, None])
        share_col = len(s.labels) + 3
        for row in sheet.iter_rows(min_row=2, min_col=share_col, max_col=share_col):
            for cell in row:
                cell.number_format = "0.0%"
        widths = [28, *([30] * len(s.labels)), 16, 24, 20, 18]
        for i, width in enumerate(widths):
            sheet.column_dimensions[get_column_letter(i + 1)].width = width

    # Company workbook.
    wb = Workbook()
    ws = wb.active
    ws.title = "Company domains"
    # Every company usage row lands in exactly one project, so summing a
    # company's projects gives the same totals as its overall usage.
    write_domain_sheet(ws, ai, company_rows(), [], [], ["merged_domains", "note"], [30, 50])
    if usage_enabled:
        def in_sovereign(p):
            return p["organisation"] == SOVEREIGN_AI_ORGANISATION

        n = write_projects_sheet(wb.create_sheet("Sovereign AI"), ai, "company", company_usage, in_sovereign)
        eprint(f"{SOVEREIGN_AI_ORGANISATION}: {n} company/project row(s).")
        write_projects_sheet(
            wb.create_sheet("Other projects"), ai, "company", company_usage, lambda p: not in_sovereign(p)
        )
        write_monthly_sheet(wb.create_sheet("Monthly usage"), ai, "company", company_usage)
        write_by_month_sheet(wb.create_sheet("By month"), ai, "companies", company_usage)
        write_unmatched_sheet(wb.create_sheet("Unmatched usage"), ai, unmatched)
        write_sector_totals_sheet(wb.create_sheet("Sector totals"), ai, ai_sectors)
    wb.save(args.output)

    # Non-company workbook: same layout, one row per institution. The second
    # sheet lists the University of Bristol (Isambard-AI) organisation's
    # projects, as the company workbook's lists Sovereign AI's.
    wb = Workbook()
    ws = wb.active
    ws.title = "Non-company domains"
    write_domain_sheet(
        ws, ai, institution_rows(institutions, excluded_usage),
        ["category"], [14],
        ["merged_domains", "matched_by", "note"], [30, 30, 50],
    )
    if usage_enabled:
        def in_bristol(p):
            return p["organisation"] == BRISTOL_ORGANISATION

        n = write_projects_sheet(wb.create_sheet(BRISTOL_SHEET), ai, "institution", excluded_usage, in_bristol)
        eprint(f"{BRISTOL_ORGANISATION}: {n} institution/project row(s).")
        if not n:
            eprint(f"Warning: no non-company usage or members in organisation {BRISTOL_ORGANISATION!r} — check the name.")
        write_projects_sheet(
            wb.create_sheet("Other projects"), ai, "institution", excluded_usage, lambda p: not in_bristol(p)
        )
        write_monthly_sheet(wb.create_sheet("Monthly usage"), ai, "institution", excluded_usage)
        write_by_month_sheet(wb.create_sheet("By month"), ai, "institutions", excluded_usage)
        write_sector_totals_sheet(wb.create_sheet("Sector totals"), ai, ai_sectors)
    wb.save(non_company_output)

    # Isambard 3 workbook: the non-company workbook's layout, but nothing is
    # left out as a company. Every counted user's domain is grouped by
    # institution, so a company (not expected here) is just another row with
    # category "company", and the totals don't depend on domain_overrides.csv:
    # the overrides and eduGAIN only set the category column and merge a
    # university's domains into one row. Hence no new column either.
    if isambard3:
        label = isambard3.labels[0]
        isambard3_seen = set()  # domains met through the offering

        def isambard3_institution_of(email: str | None) -> str | None:
            hit = classified(email)
            if hit is None:
                return None
            isambard3_seen.add(hit[0])
            return institution_of(*hit)

        isambard3_usage = aggregate_usage(isambard3, isambard3_institution_of, email_by_user_uuid)
        isambard3_domain_users, _, isambard3_not_counted = users_by_domain(all_users, isambard3.counted_emails)
        isambard3_rows = [(d, emails, classification_of(d)) for d, emails in isambard3_domain_users.items()]
        # A domain found only through the offering (user missing from /api/users/) gets a row with user_count 0.
        isambard3_rows += [(d, [], classification_of(d)) for d in sorted(isambard3_seen - isambard3_domain_users.keys())]
        isambard3_institutions = group_institutions(isambard3_rows)
        isambard3_unmatched = unmatched_rows(isambard3)
        isambard3_sectors = sector_totals(isambard3)

        wb = Workbook()
        ws = wb.active
        ws.title = "Domains"
        write_domain_sheet(
            ws, isambard3, institution_rows(isambard3_institutions, isambard3_usage, review=False),
            ["category"], [14],
            ["merged_domains", "matched_by", "note"], [30, 30, 50],
            review=False,
        )

        def in_isambard3_bristol(p):
            return p["organisation"] == ISAMBARD3_ORGANISATION

        n_isambard3_bristol = write_projects_sheet(
            wb.create_sheet(ISAMBARD3_SHEET), isambard3, "institution", isambard3_usage, in_isambard3_bristol
        )
        write_projects_sheet(
            wb.create_sheet("Other projects"), isambard3, "institution", isambard3_usage,
            lambda p: not in_isambard3_bristol(p),
        )
        write_monthly_sheet(wb.create_sheet("Monthly usage"), isambard3, "institution", isambard3_usage)
        write_by_month_sheet(wb.create_sheet("By month"), isambard3, "institutions", isambard3_usage)
        write_unmatched_sheet(wb.create_sheet("Unmatched usage"), isambard3, isambard3_unmatched)
        write_sector_totals_sheet(wb.create_sheet("Sector totals"), isambard3, isambard3_sectors)
        wb.save(isambard3_output)

        hours_label = f"{isambard3.component_type} {isambard3.unit}"
        institution_total = sum(isambard3_usage.total_hours.values(), Decimal(0))
        unmatched_total = sum(isambard3_sectors["unmatched_hours"].values(), Decimal(0))
        eprint(f"\n=== {label} ===")
        eprint(
            f"Counting {sum(len(e) for e in isambard3_domain_users.values())} user(s) with an account on, usage on, "
            f"or a project on {label}; leaving out {isambard3_not_counted} user(s) with none of these."
        )
        eprint(f"Institutions: {len(isambard3_institutions)} (from {len(isambard3_rows)} domain(s))")
        eprint(
            f"All {hours_label}: {isambard3_sectors['all_hours']:,.2f} "
            f"(= institutions + unmatched: {institution_total + unmatched_total:,.2f})"
        )
        if isambard3_unmatched:
            eprint(
                f"Unmatched: {len(isambard3_unmatched)} usage row(s), {unmatched_total:,.2f} {isambard3.unit} — "
                f"see the 'Unmatched usage' sheet."
            )
        if not isambard3.usage_rows:
            eprint(
                f"Warning: no non-zero '{isambard3.component_type}' usage on {label} — check "
                f"--isambard3-component-type."
            )
        eprint(f"{ISAMBARD3_ORGANISATION}: {n_isambard3_bristol} institution/project row(s).")
        if not n_isambard3_bristol:
            eprint(f"Warning: no usage or members in organisation {ISAMBARD3_ORGANISATION!r} — check the name.")
        company_rows_ = sorted(k for k, inst in isambard3_institutions.items() if inst["category"] == "company")
        if company_rows_:
            eprint(
                f"Note: {len(company_rows_)} row(s) on {label} have category 'company' (no rule recognised them "
                f"as non-company): {capped(company_rows_)}. Their usage is included either way."
            )

    to_review = sorted(
        [(d, "company", len(c["emails"])) for d, c in companies.items()]
        + [(d, c["category"], len(e)) for d, e, c in excluded_rows]
    )
    flagged = [(d, cat, n, status) for d, cat, n in to_review if (status := review_status(d, cat))]
    if previous is None:
        eprint("\n(Pass --previous LAST_MONTH.xlsx to flag domains that are new since that report.)")
    elif flagged:
        eprint(
            f"\n{len(flagged)} domain(s) new or changed since {args.previous.name} (new column in the company and "
            f"non-company workbooks); add an override to {args.overrides.name} for any that are classified wrongly:"
        )
        for d, cat, n, status in flagged:
            eprint(f"  {d}: {cat}, {n} user(s) [{status}]")
    else:
        eprint(f"\nNo domains new or changed since {args.previous.name}.")

    eprint(
        f"\n{len(companies)} candidate company domain(s) written to {args.output}, "
        f"{len(institutions)} non-company institution(s) to {non_company_output}"
        + (f", {len(isambard3_institutions)} {label} institution(s) to {isambard3_output}" if isambard3 else "")
        + ". Review single-user domains especially closely — they're the likeliest "
        "false positives (personal-looking domain, contractor, typo) or, if a "
        "generic-looking address was actually a company alias, false negatives."
    )


if __name__ == "__main__":
    main()
