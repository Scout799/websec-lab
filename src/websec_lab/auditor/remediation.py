"""Export tested local defense candidates without modifying the live bank."""

from __future__ import annotations

import yaml

from websec_lab.config import LabSettings
from websec_lab.defense import expand_partner_origins, load_defense_settings


def build_defense_plan(record: dict, settings: LabSettings) -> dict:
    catalog = load_defense_settings()
    partner = settings.service("partner")
    origins = list(
        dict.fromkeys(
            [
                partner.public_origin.rstrip("/"),
                f"http://127.0.0.1:{partner.port}",
                f"http://localhost:{partner.port}",
            ]
        )
    )
    complete = (
        record.get("status") in {"done", "partial"}
        and record.get("completed") == record.get("total")
        and bool(record.get("rows"))
    )
    proposals = []
    for recommendation in record.get("summary", {}).get("recommendations", []):
        name = recommendation.get("profile")
        if name not in catalog.profiles:
            continue
        original = catalog.profile(name)
        profile = expand_partner_origins(original, origins)
        headers = {}
        if profile.xfo:
            headers["X-Frame-Options"] = [profile.xfo, *profile.xfo_extra]
        if profile.csp_header_value():
            headers[profile.csp_header_name()] = [
                profile.csp_header_value(),
                *profile.csp_extra_raw,
            ]
        if profile.coop:
            headers["Cross-Origin-Opener-Policy"] = [profile.coop]
        definition = {
            "description": profile.description,
            "headers": {
                "xfo": profile.xfo,
                "xfo_extra": list(profile.xfo_extra),
                "csp_frame_ancestors": profile.csp_frame_ancestors,
                "csp_report_only": profile.csp_report_only,
                "csp_extra_raw": list(profile.csp_extra_raw),
                "coop": profile.coop,
            },
            "cookie": {
                "samesite": profile.cookie_samesite,
                "secure": profile.cookie_secure,
                "httponly": profile.cookie_httponly,
            },
            "business": {
                "confirm_mode": profile.confirm_mode,
                "one_time_token": profile.one_time_token,
                "reauth_ttl_seconds": profile.reauth_ttl_seconds,
            },
            "frame_busting": profile.frame_busting,
        }
        cases = [row for row in record["rows"] if row.get("profile") == name]
        snapshots_present = bool(cases) and all(
            isinstance(row.get("profile_definition"), dict)
            and isinstance(row.get("actual_defense"), dict)
            for row in cases
        )
        configuration_matches = snapshots_present and all(
            row["profile_definition"] == original.as_dict()
            and isinstance(row.get("partner_embed_origins"), list)
            and row["actual_defense"]
            == expand_partner_origins(original, row["partner_embed_origins"]).as_dict()
            for row in cases
        )
        eligible = bool(
            complete
            and recommendation.get("satisfies_test_set")
            and recommendation.get("fully_observed")
            and recommendation.get("complete")
            and configuration_matches
        )
        configuration_note = (
            "当前定义与本批次保存的配置一致。"
            if configuration_matches
            else (
                "当前配置与测试时定义不同，需要重新验证。"
                if snapshots_present
                else "缺少测试时配置快照，此记录仅供查看。"
            )
        )
        proposals.append(
            {
                "profile": name,
                "eligible": eligible,
                "configuration_matches_tests": configuration_matches,
                "configuration_note": configuration_note,
                "label": "满足本批次安全与业务要求" if eligible else "本批次未满足或证据不完整",
                "headers": headers,
                "yaml": yaml.safe_dump(
                    {"default_profile": name, "profiles": {name: definition}},
                    allow_unicode=True,
                    sort_keys=False,
                ),
                "case_ids": [row["case_id"] for row in cases],
                "cases": [
                    {"case_id": row["case_id"], "report_ready": bool(row.get("report_ready"))}
                    for row in cases
                ],
                "tested_conditions": record.get("spec", {}),
            }
        )
    return {
        "batch_id": record["batch_id"],
        "complete": complete,
        "proposals": proposals,
        "eligible_profiles": [item["profile"] for item in proposals if item["eligible"]],
        "partner_origins": origins,
        "scope": "候选配置仅依据本批次的攻击者来源与正常业务对照评估，适用于本地课程实验。",
        "address_mapping": "批次使用随机隔离地址；导出配置按当前项目的合作方服务地址展开。",
        "application": "可另存为独立防御配置供后续复测。此页面不会自动修改正在运行的银行。",
    }
