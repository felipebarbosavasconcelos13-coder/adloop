"""Search Console write tools: submit or remove a sitemap, add or remove a property.

Same safety model as every other AdLoop write:

    1. ``draft_*`` validates, reads the current state, stores a ChangePlan and
       returns a PREVIEW — nothing is sent to Search Console.
    2. ``confirm_and_apply(plan_id, dry_run=true)`` runs :func:`preflight`.
       Search Console has no validate-only mode, so the dry run re-reads the
       property and the sitemap and re-checks every gate.
    3. ``confirm_and_apply(plan_id, dry_run=false)`` runs :func:`apply_plan`,
       which re-checks the state it pinned at draft time before writing.

``gsc.write_enabled`` gates all of it: the read-write ``webmasters`` scope is
only requested when it is on (see ``adloop.auth._requested_scopes``), so
people who only read reports never grant AdLoop write access to Search
Console.

What these writes do and do not do:

* Submitting a sitemap asks Google to read it. It does not guarantee crawling
  or indexing. Resubmitting an existing one is allowed and asks for a re-read.
* Removing a sitemap removes it from Search Console's list. Pages stay in the
  index, and Google can still find the file through robots.txt.
* Adding a property puts it in this Google account's Search Console as an
  unverified property; ownership verification stays in Search Console.
* Removing a property takes it out of this account's Search Console. Other
  owners and users keep their access.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from adloop.config import AdLoopConfig
    from adloop.safety.preview import ChangePlan

PLATFORM = "gsc"

OPERATIONS = frozenset({
    "gsc_submit_sitemap",
    "gsc_delete_sitemap",
    "gsc_add_site",
    "gsc_delete_site",
})

# Permission levels that may submit and remove sitemaps (Owner, Full user).
_SITEMAP_WRITERS = frozenset({"siteOwner", "siteFullUser"})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _require_writes(config: AdLoopConfig) -> None:
    if config.gsc.write_enabled:
        return
    from adloop.runtime import deployment_mode

    if deployment_mode() == "server":
        raise RuntimeError(
            "Search Console writes are disabled for this workspace. They are "
            "enabled on the AdLoop Cloud side; turning them on also asks for a "
            "re-consent with the Search Console read-write scope."
        )
    raise RuntimeError(
        "Search Console writes are disabled. Set 'write_enabled: true' under "
        "'gsc:' in the AdLoop config and restart the MCP server; the next call "
        "asks you to re-consent with the Search Console read-write scope."
    )


def _blocked(operation: str, config: AdLoopConfig) -> dict | None:
    from adloop.safety.guards import blocked_operation_error

    return blocked_operation_error(operation, config.safety)


def _client(config: AdLoopConfig):
    from adloop.gsc.client import get_gsc_write_client

    return get_gsc_write_client(config)


def _store(operation: str, entity_type: str, entity_id: str, changes: dict,
           *, warnings: list[str] | None = None,
           double_confirm: bool = False) -> dict:
    from adloop.safety.guards import store_draft
    from adloop.safety.preview import ChangePlan

    plan = ChangePlan(
        operation=operation,
        entity_type=entity_type,
        entity_id=str(entity_id),
        customer_id="",
        changes=changes,
        requires_double_confirm=double_confirm,
        platform=PLATFORM,
    )
    return store_draft(plan, warnings=warnings)


def _scope_fix(config: AdLoopConfig) -> str:
    """How to get a token with the read-write scope, for this credential source."""
    from adloop.auth import _get_credentials_path, _requested_scopes

    if _get_credentials_path(config) is not None:
        return (
            "Confirm 'write_enabled: true' under 'gsc:', delete "
            "~/.adloop/token.json and re-run any tool to re-consent."
        )
    # No OAuth client file: AdLoop runs on Application Default Credentials
    # (gcloud or GOOGLE_APPLICATION_CREDENTIALS), whose scopes were fixed
    # when they were created. Re-creating them keeps the other scopes.
    scopes = ",".join(
        ["https://www.googleapis.com/auth/cloud-platform", *_requested_scopes(config)]
    )
    return (
        "AdLoop uses Application Default Credentials here (gcloud), and they "
        "were created without it. Re-create them with every scope AdLoop "
        f"needs: gcloud auth application-default login --scopes={scopes} "
        "(add the --client-id-file you used before, if any)."
    )


def _translate_http_error(exc: Exception, config: AdLoopConfig | None = None) -> Exception:
    """Turn a missing-scope or permission 403 into an actionable error."""
    text = str(exc).lower()
    if "insufficient" in text and "scope" in text:
        fix = _scope_fix(config) if config is not None else (
            "Re-consent with the read-write scope (gsc.write_enabled)."
        )
        return RuntimeError(
            "Search Console rejected the write: the Google credentials lack the "
            "Search Console read-write scope (https://www.googleapis.com/auth/"
            "webmasters); they only carry read access. " + fix
        )
    if "permission" in text and ("insufficient" in text or "does not have" in text):
        return RuntimeError(
            "Search Console rejected the write: the Google account lacks "
            "permission on the property. Submitting or removing sitemaps needs "
            "Owner or Full user permission on the property."
        )
    return exc


def _sites(client) -> dict[str, str]:
    """site_url -> permission level, for every property this account sees."""
    entries = client.sites().list().execute().get("siteEntry", []) or []
    return {e["siteUrl"]: e.get("permissionLevel", "unknown") for e in entries}


def _sitemap(client, site_url: str, sitemap_url: str) -> dict | None:
    """The submitted sitemap, or None when it is not submitted."""
    from adloop.gsc.common import http_status

    try:
        return client.sitemaps().get(siteUrl=site_url, feedpath=sitemap_url).execute()
    except Exception as exc:
        if http_status(exc) == 404:
            return None
        raise


def _check_sitemap_permission(sites: dict[str, str], site_url: str) -> str | None:
    level = sites.get(site_url)
    if level is None:
        return (
            f"This Google account has no access to '{site_url}' in Search "
            "Console (see list_gsc_sites)."
        )
    if level not in _SITEMAP_WRITERS:
        return (
            f"This Google account is '{level}' on '{site_url}'. Submitting or "
            "removing sitemaps needs Owner or Full user permission; an owner can "
            "grant it in Search Console → Settings → Users and permissions."
        )
    return None


def _valid_site_url(site_url: str) -> bool:
    if site_url.startswith("sc-domain:"):
        domain = site_url[len("sc-domain:"):]
        return bool(domain) and "/" not in domain and "." in domain
    return site_url.startswith(("http://", "https://")) and site_url.endswith("/")


# ---------------------------------------------------------------------------
# Draft tools
# ---------------------------------------------------------------------------


def draft_gsc_sitemap(
    config: AdLoopConfig,
    *,
    sitemap_url: str,
    site_url: str = "",
    action: str = "submit",
) -> dict:
    """Submit (or resubmit) a sitemap, or remove it from Search Console."""
    from adloop.gsc.common import property_mismatch_error, resolve_site, url_in_property
    from adloop.gsc.sitemaps import format_sitemap

    _require_writes(config)
    action = (action or "submit").strip().lower()
    if action not in ("submit", "delete"):
        return {"error": "action must be 'submit' or 'delete'."}
    operation = f"gsc_{action}_sitemap"
    blocked = _blocked(operation, config)
    if blocked:
        return blocked

    site_url, error = resolve_site(config, site_url, needs_pages=True)
    if error:
        return error
    sitemap_url = (sitemap_url or "").strip()
    if not sitemap_url:
        return {"error": "sitemap_url is required: the full URL of the sitemap file."}
    if not url_in_property(sitemap_url, site_url):
        return property_mismatch_error(sitemap_url, site_url, field="sitemap_url")

    client = _client(config)
    try:
        refusal = _check_sitemap_permission(_sites(client), site_url)
        if refusal:
            return {"error": refusal}
        existing = _sitemap(client, site_url, sitemap_url)
    except Exception as exc:
        raise _translate_http_error(exc, config) from exc

    changes: dict[str, Any] = {"site_url": site_url, "sitemap_url": sitemap_url, "action": action}
    warnings: list[str] = []

    if action == "submit":
        from adloop.ads.write import _validate_urls

        bad, inconclusive = _validate_urls([sitemap_url])
        if bad.get(sitemap_url):
            return {
                "error": (
                    f"sitemap_url '{sitemap_url}' is not reachable: {bad[sitemap_url]}. "
                    "Google would fail to read it; publish the file first."
                )
            }
        warnings.extend(inconclusive.values())
        changes["already_submitted"] = existing is not None
        if existing is not None:
            current = format_sitemap(existing)
            changes["current"] = {
                key: current[key]
                for key in ("last_submitted", "last_downloaded", "errors", "warnings", "is_pending")
            }
            warnings.append(
                "This sitemap is already submitted: submitting it again asks "
                "Google to re-read it, nothing else changes."
            )
        warnings.append(
            "Submitting asks Google to read the sitemap. It does not guarantee "
            "that the URLs in it are crawled or indexed."
        )
        return _store(operation, "gsc_sitemap", sitemap_url, changes, warnings=warnings)

    if existing is None:
        return {
            "error": (
                f"'{sitemap_url}' is not submitted for '{site_url}', so there is "
                "nothing to remove (see list_gsc_sitemaps)."
            )
        }
    current = format_sitemap(existing)
    changes["current"] = {
        key: current[key]
        for key in ("last_submitted", "last_downloaded", "is_index", "contents")
    }
    # Pinned: apply refuses when someone resubmitted the sitemap in between.
    changes["pinned_last_submitted"] = current["last_submitted"]
    warnings.append(
        "Removes the sitemap from Search Console's list and its reporting. "
        "Pages stay in Google's index, and Google can still read the file "
        "if robots.txt or another sitemap points to it. Submitting it again "
        "undoes this."
    )
    if current["is_index"]:
        warnings.append(
            "This is a sitemap index: the sitemaps it lists drop out of the "
            "report with it."
        )
    return _store(operation, "gsc_sitemap", sitemap_url, changes,
                  warnings=warnings, double_confirm=True)


def draft_gsc_site(
    config: AdLoopConfig,
    *,
    site_url: str,
    action: str = "add",
) -> dict:
    """Add a property to this Google account's Search Console, or remove it."""
    _require_writes(config)
    action = (action or "add").strip().lower()
    if action not in ("add", "delete"):
        return {"error": "action must be 'add' or 'delete'."}
    operation = f"gsc_{action}_site"
    blocked = _blocked(operation, config)
    if blocked:
        return blocked

    site_url = (site_url or "").strip()
    if not _valid_site_url(site_url):
        return {
            "error": (
                "site_url must be a URL-prefix property ending in '/', e.g. "
                "'https://www.example.com/', or a domain property, e.g. "
                "'sc-domain:example.com'."
            )
        }

    client = _client(config)
    try:
        sites = _sites(client)
    except Exception as exc:
        raise _translate_http_error(exc, config) from exc

    if action == "add":
        if site_url in sites:
            return {
                "status": "NO_CHANGE",
                "message": f"'{site_url}' is already in this account's Search Console.",
                "permission_level": sites[site_url],
            }
        warnings = [
            "Adds the property to this Google account's Search Console as "
            "unverified. It shows no data until ownership is verified in "
            "Search Console (HTML file, meta tag, DNS record, Google Analytics "
            "or Tag Manager); AdLoop does not verify it.",
        ]
        if site_url.startswith("sc-domain:"):
            warnings.append("A domain property can only be verified with a DNS record.")
        return _store(operation, "gsc_site", site_url,
                      {"site_url": site_url, "action": action}, warnings=warnings)

    if site_url not in sites:
        return {
            "error": (
                f"'{site_url}' is not in this account's Search Console, so there "
                "is nothing to remove (see list_gsc_sites)."
            )
        }
    level = sites[site_url]
    changes = {"site_url": site_url, "action": action, "permission_level": level}
    warnings = [
        f"Removes '{site_url}' from this Google account's Search Console "
        f"(it is '{level}' there). Other owners and users keep their access "
        "and the data is not deleted, but this account stops seeing it and "
        "AdLoop's Search Console tools stop working for it.",
        "Adding it back may need ownership verification again.",
    ]
    if config.gsc.site_url == site_url:
        warnings.append(
            "This is the property set as gsc.site_url in the AdLoop config; "
            "change that setting afterwards."
        )
    return _store(operation, "gsc_site", site_url, changes,
                  warnings=warnings, double_confirm=True)


# ---------------------------------------------------------------------------
# confirm_and_apply hooks
# ---------------------------------------------------------------------------


def _check_state(client, plan: ChangePlan) -> dict:
    """Re-read what the plan acts on; raise when it changed since the preview."""
    changes = plan.changes
    site_url = changes["site_url"]
    op = plan.operation
    sites = _sites(client)

    if op in ("gsc_submit_sitemap", "gsc_delete_sitemap"):
        refusal = _check_sitemap_permission(sites, site_url)
        if refusal:
            raise RuntimeError(refusal)
        existing = _sitemap(client, site_url, changes["sitemap_url"])
        checks: dict[str, Any] = {"permission": sites[site_url]}
        if op == "gsc_delete_sitemap":
            if existing is None:
                raise RuntimeError(
                    "The sitemap is no longer submitted; someone removed it "
                    "since the preview. Nothing to do."
                )
            if existing.get("lastSubmitted") != changes.get("pinned_last_submitted"):
                raise RuntimeError(
                    "The sitemap was resubmitted since the preview. Draft the "
                    "removal again so the preview shows its current state."
                )
            checks["sitemap_unchanged"] = True
        else:
            checks["already_submitted"] = existing is not None
        return checks

    if op == "gsc_add_site":
        if site_url in sites:
            raise RuntimeError(f"'{site_url}' was added since the preview. Nothing to do.")
        return {"site_absent": True}

    if site_url not in sites:
        raise RuntimeError(f"'{site_url}' was removed since the preview. Nothing to do.")
    if sites[site_url] != changes.get("permission_level"):
        raise RuntimeError(
            f"This account's permission on '{site_url}' changed since the preview "
            f"({changes.get('permission_level')} → {sites[site_url]}). Draft again."
        )
    return {"site_present": True, "permission_unchanged": True}


def preflight(config: AdLoopConfig, plan: ChangePlan) -> dict:
    """Dry run: re-check the gates and re-read the target; nothing is written."""
    _require_writes(config)
    try:
        return _check_state(_client(config), plan)
    except RuntimeError:
        raise
    except Exception as exc:
        raise _translate_http_error(exc, config) from exc


def apply_plan(config: AdLoopConfig, plan: ChangePlan) -> dict:
    """Execute a Search Console plan. Called by ``confirm_and_apply``."""
    _require_writes(config)
    try:
        return _apply(config, plan)
    except RuntimeError:
        raise
    except Exception as exc:
        raise _translate_http_error(exc, config) from exc


def _apply(config: AdLoopConfig, plan: ChangePlan) -> dict:
    from adloop.gsc.sitemaps import format_sitemap

    client = _client(config)
    _check_state(client, plan)
    changes = plan.changes
    site_url = changes["site_url"]
    op = plan.operation

    if op == "gsc_submit_sitemap":
        client.sitemaps().submit(siteUrl=site_url, feedpath=changes["sitemap_url"]).execute()
        result: dict[str, Any] = {"site_url": site_url, "sitemap_url": changes["sitemap_url"],
                                  "submitted": True}
        try:
            # Best effort: Google processes the file asynchronously, so the
            # status right after a submit is usually "pending".
            state = _sitemap(client, site_url, changes["sitemap_url"])
        except Exception:  # noqa: BLE001 — the submit itself succeeded
            state = None
        if state:
            result["sitemap"] = format_sitemap(state)
        result["next_step"] = (
            "Google reads the sitemap asynchronously. Check its status later "
            "with get_gsc_sitemap."
        )
        return result

    if op == "gsc_delete_sitemap":
        client.sitemaps().delete(siteUrl=site_url, feedpath=changes["sitemap_url"]).execute()
        return {"site_url": site_url, "sitemap_url": changes["sitemap_url"], "removed": True}

    if op == "gsc_add_site":
        client.sites().add(siteUrl=site_url).execute()
        return {
            "site_url": site_url,
            "added": True,
            "next_step": (
                "Verify ownership in Search Console (Settings → Ownership "
                "verification); the property shows no data before that."
            ),
        }

    if op == "gsc_delete_site":
        client.sites().delete(siteUrl=site_url).execute()
        return {"site_url": site_url, "removed": True}

    raise RuntimeError(f"Unknown Search Console operation '{op}'.")
