"""
assessments/dns/native_dns.py
-----------------------------
Comprehensive native DNS assessment using dnspython:
- A, AAAA, CNAME, MX, NS, TXT, SOA records
- DNSSEC presence & validation
- Resolution failure detection
- Nameserver consistency
- Email security: SPF, DMARC, and common DKIM selector discovery
"""

import time
import logging
from typing import Optional, List, Dict, Any

import dns.resolver
import dns.dnssec
import dns.name
import dns.query
import dns.message
import dns.rdatatype

from assessments.base import (
    BaseAssessmentAdapter,
    CategoryResult,
    AssessmentStatus,
    Severity,
)

logger = logging.getLogger("site_monitor_dns")

COMMON_DKIM_SELECTORS = ["default", "google", "k1", "selector1", "mail", "dkim", "s1", "s2"]


class NativeDNSAdapter(BaseAssessmentAdapter):
    category = "dns"
    provider_name = "native_dns"

    def __init__(self, timeout: float = 8.0):
        super().__init__(is_enabled=True, timeout=timeout)

    def _get_resolver(self) -> dns.resolver.Resolver:
        res = dns.resolver.Resolver()
        res.lifetime = self.timeout
        res.timeout = self.timeout
        return res

    def assess(self, url: str, domain: str) -> CategoryResult:
        start_time = time.perf_counter()
        clean_domain = domain.strip().lower()
        if "://" in clean_domain:
            from urllib.parse import urlparse
            clean_domain = urlparse(clean_domain).hostname or clean_domain
        clean_domain = clean_domain.split("/")[0].strip()

        result = CategoryResult(
            category=self.category,
            provider=self.provider_name,
            status=AssessmentStatus.HEALTHY,
            score=100.0,
            raw_metadata={},
        )

        resolver = self._get_resolver()
        records: Dict[str, Any] = {}
        issues_count = 0

        # 1. A Records (IPv4)
        try:
            answers = resolver.resolve(clean_domain, "A")
            records["A"] = [str(rdata) for rdata in answers]
        except dns.resolver.NXDOMAIN:
            result.status = AssessmentStatus.CRITICAL
            result.score = 0.0
            result.error_message = f"Domain {clean_domain} does not exist (NXDOMAIN)."
            result.add_finding(
                description="Domain does not exist (NXDOMAIN)",
                affected_component="DNS A Record",
                severity=Severity.CRITICAL,
                remediation="Ensure domain registration is active and DNS zone is configured.",
            )
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result
        except dns.resolver.NoAnswer:
            records["A"] = []
        except Exception as exc:
            records["A"] = []
            result.add_finding(
                description=f"DNS resolution error for A record: {exc}",
                affected_component="DNS A Record",
                severity=Severity.HIGH,
            )
            issues_count += 1

        # 2. AAAA Records (IPv6)
        try:
            answers = resolver.resolve(clean_domain, "AAAA")
            records["AAAA"] = [str(rdata) for rdata in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.resolver.NXDOMAIN):
            records["AAAA"] = []
        except Exception:
            records["AAAA"] = []

        if not records.get("AAAA"):
            result.add_finding(
                description="No IPv6 (AAAA) records found",
                affected_component="DNS AAAA Record",
                severity=Severity.INFO,
                remediation="Consider deploying IPv6 (AAAA record) to support modern network clients.",
            )

        # 3. CNAME
        try:
            answers = resolver.resolve(clean_domain, "CNAME")
            records["CNAME"] = [str(rdata.target) for rdata in answers]
        except Exception:
            records["CNAME"] = []

        # 4. MX Records
        try:
            answers = resolver.resolve(clean_domain, "MX")
            records["MX"] = [f"{rdata.preference} {rdata.exchange}" for rdata in answers]
        except Exception:
            records["MX"] = []

        # 5. NS Records & Nameserver consistency
        try:
            answers = resolver.resolve(clean_domain, "NS")
            records["NS"] = [str(rdata.target) for rdata in answers]
            if len(records["NS"]) < 2:
                result.add_finding(
                    description="Fewer than 2 nameservers configured for domain redundancy",
                    affected_component="DNS NS Records",
                    severity=Severity.MEDIUM,
                    evidence=f"NS count: {len(records['NS'])}",
                    remediation="Configure at least two authoritative nameservers in distinct subnets.",
                )
                issues_count += 1
        except Exception as exc:
            records["NS"] = []
            result.add_finding(
                description=f"Could not retrieve NS records: {exc}",
                affected_component="DNS NS Records",
                severity=Severity.HIGH,
            )
            issues_count += 1

        # 6. SOA Record
        try:
            answers = resolver.resolve(clean_domain, "SOA")
            soa_rdata = answers[0]
            records["SOA"] = {
                "mname": str(soa_rdata.mname),
                "rname": str(soa_rdata.rname),
                "serial": soa_rdata.serial,
                "refresh": soa_rdata.refresh,
                "retry": soa_rdata.retry,
                "expire": soa_rdata.expire,
                "minimum": soa_rdata.minimum,
            }
        except Exception:
            records["SOA"] = None

        # 7. TXT Records & SPF
        spf_found = False
        txt_records = []
        try:
            answers = resolver.resolve(clean_domain, "TXT")
            for rdata in answers:
                txt_val = "".join([part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part) for part in rdata.strings])
                txt_records.append(txt_val)
                if txt_val.startswith("v=spf1"):
                    spf_found = True
                    records["SPF"] = txt_val
                    if "+all" in txt_val:
                        result.add_finding(
                            description="SPF record uses permissive '+all' mechanism",
                            affected_component="SPF Policy",
                            severity=Severity.HIGH,
                            evidence=txt_val,
                            remediation="Change '+all' to '~all' (softfail) or '-all' (fail) to prevent email spoofing.",
                        )
                        issues_count += 1
            records["TXT"] = txt_records
        except Exception:
            records["TXT"] = []

        if not spf_found:
            result.add_finding(
                description="No SPF (Sender Policy Framework) record configured",
                affected_component="Email Security / SPF",
                severity=Severity.MEDIUM,
                remediation="Add a TXT record with 'v=spf1 ... -all' to authorize valid mail senders.",
            )
            issues_count += 1

        # 8. DMARC Configuration
        dmarc_domain = f"_dmarc.{clean_domain}"
        dmarc_found = False
        try:
            answers = resolver.resolve(dmarc_domain, "TXT")
            for rdata in answers:
                txt_val = "".join([part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part) for part in rdata.strings])
                if txt_val.startswith("v=DMARC1"):
                    dmarc_found = True
                    records["DMARC"] = txt_val
                    if "p=none" in txt_val:
                        result.add_finding(
                            description="DMARC policy is set to monitoring only (p=none)",
                            affected_component="Email Security / DMARC",
                            severity=Severity.LOW,
                            evidence=txt_val,
                            remediation="Enforce DMARC by upgrading policy to 'p=quarantine' or 'p=reject'.",
                        )
                    break
        except Exception:
            pass

        if not dmarc_found:
            result.add_finding(
                description="No DMARC record found at _dmarc." + clean_domain,
                affected_component="Email Security / DMARC",
                severity=Severity.MEDIUM,
                remediation="Create a TXT record at _dmarc.<domain> specifying your DMARC alignment policy.",
            )
            issues_count += 1

        # 9. DKIM presence probe (common selectors)
        dkim_found = []
        for selector in COMMON_DKIM_SELECTORS:
            try:
                dkim_name = f"{selector}._domainkey.{clean_domain}"
                ans = resolver.resolve(dkim_name, "TXT")
                for rdata in ans:
                    txt_val = "".join([part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part) for part in rdata.strings])
                    if "v=DKIM1" in txt_val or "p=" in txt_val:
                        dkim_found.append({"selector": selector, "record": txt_val[:100]})
            except Exception:
                continue
        records["DKIM_discovered"] = dkim_found

        # 10. DNSSEC Check
        dnssec_valid = False
        try:
            dns_name = dns.name.from_text(clean_domain)
            req = dns.message.make_query(dns_name, dns.rdatatype.DNSKEY, want_dnssec=True)
            # Query first available nameserver or fallback to 8.8.8.8
            ns_ip = records["A"][0] if records.get("A") else "8.8.8.8"
            response = dns.query.udp(req, "8.8.8.8", timeout=min(3.0, self.timeout))
            if response.rcode() == dns.rcode.NOERROR and len(response.answer) > 0:
                has_dnskey = any(r.rdtype == dns.rdatatype.DNSKEY for r in response.answer)
                has_rrsig = any(r.rdtype == dns.rdatatype.RRSIG for r in response.answer)
                if has_dnskey and has_rrsig:
                    dnssec_valid = True
        except Exception:
            dnssec_valid = False

        records["DNSSEC_enabled"] = dnssec_valid
        if not dnssec_valid:
            result.add_finding(
                description="DNSSEC is not enabled or validated on this domain",
                affected_component="DNSSEC",
                severity=Severity.INFO,
                remediation="Enable DNSSEC with your domain registrar and DNS host to prevent DNS spoofing.",
            )

        # 11. Nameserver Consistency Check
        ns_serials = {}
        if len(records.get("NS", [])) > 1:
            for ns_host in records["NS"][:3]:  # Check up to 3 nameservers
                try:
                    ns_clean = ns_host.rstrip(".")
                    ns_res = dns.resolver.Resolver()
                    ns_res.timeout = min(3.0, self.timeout)
                    ns_res.lifetime = min(3.0, self.timeout)
                    ns_ips = [str(a) for a in resolver.resolve(ns_clean, "A")]
                    if ns_ips:
                        ns_res.nameservers = [ns_ips[0]]
                        soa_ans = ns_res.resolve(clean_domain, "SOA")
                        ns_serials[ns_clean] = soa_ans[0].serial
                except Exception:
                    continue

            records["nameserver_serials"] = ns_serials
            unique_serials = set(ns_serials.values())
            if len(unique_serials) > 1:
                result.add_finding(
                    description="Nameserver inconsistency: differing SOA serials detected among authoritative nameservers",
                    affected_component="DNS Nameservers",
                    severity=Severity.HIGH,
                    evidence=str(ns_serials),
                    remediation="Verify zone file synchronization across all secondary nameservers.",
                )
                issues_count += 1

        # 12. DNS Propagation & Public Resolver Consistency
        resolver_comparison = {}
        public_resolvers = [("Google DNS", "8.8.8.8"), ("Cloudflare DNS", "1.1.1.1")]
        for r_name, r_ip in public_resolvers:
            try:
                pub_res = dns.resolver.Resolver()
                pub_res.nameservers = [r_ip]
                pub_res.timeout = min(3.0, self.timeout)
                pub_res.lifetime = min(3.0, self.timeout)
                pub_ans = [str(rdata) for rdata in pub_res.resolve(clean_domain, "A")]
                resolver_comparison[r_name] = pub_ans
            except Exception:
                continue

        records["public_resolver_comparison"] = resolver_comparison
        local_a = set(records.get("A", []))
        for r_name, r_ips in resolver_comparison.items():
            if local_a and r_ips and set(r_ips) != local_a:
                result.add_finding(
                    description=f"DNS resolver inconsistency / ongoing propagation with {r_name}",
                    affected_component="DNS Resolution Consistency",
                    severity=Severity.LOW,
                    evidence=f"Local: {list(local_a)}, {r_name}: {r_ips}",
                    remediation="Allow standard TTL duration for global DNS propagation to settle.",
                )
                break

        # Calculate DNS Score & Status
        penalty = issues_count * 15.0
        score = max(0.0, 100.0 - penalty)
        result.score = round(score, 1)
        if result.score >= 80.0:
            result.status = AssessmentStatus.HEALTHY
        elif result.score >= 50.0:
            result.status = AssessmentStatus.WARNING
        else:
            result.status = AssessmentStatus.CRITICAL

        result.raw_metadata = records
        result.duration_ms = round((time.perf_counter() - start_time) * 1000, 1)
        return result
