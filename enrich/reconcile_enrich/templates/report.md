# Security Assessment Report

_Generated {{ generated_at }} · {{ report.generated_by }} · schema {{ report.schema_version }}_

## Summary

**{{ summary.total }} findings across {{ summary.hosts }} host(s).**

| Severity | Count |
| --- | --- |
{% for s in severity_order %}| {{ s|capitalize }} | {{ summary.counts[s] }} |
{% endfor %}

## Findings overview

| # | Severity | Finding | Target | CVEs | ATT&CK |
| --- | --- | --- | --- | --- | --- |
{% for f in findings %}| {{ loop.index }} | {{ f.severity.value|upper }} | {{ f.title }} | `{{ f.target.host }}{% if f.target.port %}:{{ f.target.port }}{% endif %}` | {{ f.cve_ids|join(", ") if f.cve_ids else "—" }} | {{ f.attack_techniques|join(", ") if f.attack_techniques else "—" }} |
{% endfor %}

## Details

{% for f in findings %}
### {{ loop.index }}. {{ f.title }} — {{ f.severity.value|upper }}

- **Target:** `{{ f.target.host }}{% if f.target.port %}:{{ f.target.port }}{% endif %}`{% if f.target.service %} ({{ f.target.service }}){% endif %}{% if f.target.url %} — {{ f.target.url }}{% endif %}

{% if f.cvss_score is not none %}- **CVSS:** {{ f.cvss_score }}{% if f.cvss_vector %} (`{{ f.cvss_vector }}`){% endif %}
{% endif %}{% if f.cve_ids %}- **CVEs:** {{ f.cve_ids|join(", ") }}
{% endif %}{% if f.cwe_ids %}- **CWEs:** {{ f.cwe_ids|join(", ") }}
{% endif %}{% if f.attack_techniques %}- **ATT&CK:** {% for t in f.attack_techniques %}{{ t }}{% if technique_names.get(t) %} ({{ technique_names[t] }}){% endif %}{% if not loop.last %}, {% endif %}{% endfor %}
{% endif %}
{% if f.description %}
{{ f.description }}
{% endif %}
**Evidence**
{% for e in f.evidence %}
- `{{ e.source_tool.value }}` {{ e.reference }}{% if e.detail %} — {{ e.detail }}{% endif %}
{% endfor %}
{% if f.detection %}
**Detection.** {{ f.detection }}
{% endif %}{% if f.remediation %}
**Remediation.** {{ f.remediation }}
{% endif %}
---
{% endfor %}
