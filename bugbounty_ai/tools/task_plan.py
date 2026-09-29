"""Bounded task contracts: desired evidence is separate from a command.

The conservative semantic parser is a deterministic fallback, not a general LLM.
Unknown goals never select the closest tool. A future planner must produce these
same contracts and still pass registry binding, scope, approval and Gates 0–6.
"""
from dataclasses import asdict, dataclass
import ipaddress
import re
import unicodedata


@dataclass(frozen=True)
class CapabilityContract:
    goal: str
    capability: str
    environment: str
    expected_output: str
    execution: str


CAPABILITIES = (
    CapabilityContract("interface_addresses", "system.network_summary", "KALI", "Kali arayüz adları, durumları ve gerçek IP adresleri", "Approved fixed /bin/ip -brief address; Viewer first in desktop"),
    CapabilityContract("program_rules", "program.rules_read", "MACOS", "Kaynak adresi/zamanı ve alıntılarıyla kapsam ve test kuralları", "Read-only bounded public source acquisition; no target testing"),
    CapabilityContract("bounded_research", "program.research_campaign", "MACOS", "Kapsama bağlı HTTP gözlemleri, sınırları ve kanıtlı yerel rapor", "Owned local target only; approved source policy and Gates 0–6"),
    CapabilityContract("saved_report", "report.read", "MACOS", "Mevcut projeye bağlı kaydedilmiş rapor; yeni test veya uydurma bulgu yok", "SQLite read only; no tool execution"),
)


@dataclass(frozen=True)
class TaskPlan:
    goal: str
    target: str
    environment: str
    required_capability: str
    scope: str
    expected_output: str
    supported: bool
    source_url: str = ""
    expected_ip_family: int | None = None
    expected_interface: str | None = None
    preferred_tool: str | None = None

    def to_dict(self):
        return asdict(self)


def resolve_environment_reply(text, previous):
    """Fill one missing slot from this conversation; never treat assent as scope.

    Only an explicit environment-only reply qualifies. A new command, URL or
    goal remains a new request. The result still needs a fresh server proposal.
    """
    if not previous or previous.get("status") != "CLARIFICATION_REQUIRED":
        return text
    plan = previous.get("task_plan") or {}
    if plan.get("environment") != "UNRESOLVED" or plan.get("goal") in (None, "unresolved", "compound_unresolved"):
        return text
    if not re.fullmatch(r"\s*(?:kali|macos|macbook|mac|host)(?:\s+(?:için|icin|please))?\s*[.!]?\s*", text, re.I):
        return text
    prior = previous.get("task_text")
    return f"{prior}\nOrtam: {text}" if isinstance(prior, str) and prior else text


def plan_request(text):
    normalized = unicodedata.normalize("NFKC", text).lower()
    url = re.search(r'https?://[^\s"<>]+', text)
    words = re.sub(r'https?://[^\s"<>]+', '', normalized)
    kali = bool(re.search(r'\bkali\b', words))
    mac = bool(re.search(r'\b(macos|macbook|host|ana makine|mac)\b', words)) and not re.search(r'\bmac\s+(address|adres)', words)
    environment = "KALI" if kali and not mac else "MACOS" if mac and not kali else "UNRESOLVED"
    browser = bool(re.search(r'\b(browser|tarayıcı|tarayici)\b', words))
    burp = bool(re.search(r'\bburp\b', words))
    preferred_tool = "UNRESOLVED" if browser and burp else "browser" if browser else "burp" if burp else None
    source = bool(re.search(r'\b(scope|rules?|policy|kapsam|kurallar|kuralları|kurallarını|politika)', words))
    investigate = bool(re.search(r'\b(araştır|arastir|incele|investigat|research|analy[sz]|test|assess|tarama|scan)', words))
    active = bool(re.search(r'\b(sql|sqli|xss|ssrf|idor|exploit|payload|brute|nmap|scan|tarama|zafiyet|vulnerabilit)', words))
    report = bool(re.search(r'\b(rapor|report)', words))
    devices = bool(re.search(r'\b(cihazlar|devices|hosts|computers|makineler|bilgisayarlar|komşu|neighbors)', words))
    address = bool(re.search(r'\b(ip|ips|address|addresses|adres|arayüz|arayuz|interface|interfaces)', words))
    interface = re.search(r"\b(?:eth|en|wlan)\d+\b|\blo\b", words)
    named_host = re.search(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", words)
    named_ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", words)
    remote_subject = bool(url or named_host or re.search(r"\b(hedef|sunucu|server|target|site|domain|alan\s+adı|remote)\b", words))
    goal = "unresolved"
    if (address or interface) and (devices or report) and re.search(r'\b(ve|and)\b', words):
        goal = "compound_unresolved"
    elif active:
        goal = "active_web_test" if url or re.search(r'\b(web|site|hedef|target)', words) else "active_discovery"
    elif source and (url or re.search(r'\b(program|rules?|kurallar|policy)', words)):
        goal = "program_rules"
    elif devices:
        goal = "network_devices"
    elif address and remote_subject:
        # The execution environment is not the subject being queried. A local
        # interface command cannot answer another host's address/DNS request.
        goal = "remote_address"
    elif address and named_ip:
        goal = "address_verification"
    elif address and re.search(r"\b(whois|dns|asn|geolocation|lokasyon|konum|sahip|owner)\b", words):
        goal = "address_attribution"
    elif url and not investigate and not report and not address and not re.search(r'\b(aç|open|indir|download|terminal|shell|command|komut|curl|wget)\b', words):
        goal = "program_rules"
    elif (url or re.search(r"\b(program|hedef|target)", words)) and (investigate or report):
        goal = "bounded_research"
    elif report:
        goal = "saved_report"
    elif re.search(r'\b(public|external|harici|dış)\s*(ip|adres)', words):
        goal = "public_address"
    elif re.search(r'\b(gateway|route|routing|ağ geçidi|yönlendirme)', words):
        goal = "network_routes"
    elif re.search(r'\bmac\s+(address|adres)', words):
        goal = "link_addresses"
    elif address or interface:
        goal = "interface_addresses"
    elif re.search(r'\b(terminal|shell|command|komut)', words):
        goal = "terminal_action"
    contract = next((c for c in CAPABILITIES if c.goal == goal), None)
    if contract:
        env = environment if goal == "interface_addresses" or environment != "UNRESOLVED" else contract.environment
        target = "kali-guest" if goal == "interface_addresses" and env == "KALI" else url.group(0) if url and goal == "program_rules" else "CURRENT_PROJECT" if goal == "saved_report" else "UNRESOLVED"
        scope = "LOCAL_GUEST_ONLY" if target == "kali-guest" else "READ_ONLY_SOURCE" if goal == "program_rules" else "PROJECT_BOUND" if goal == "saved_report" else "AWAITING_SOURCE_AND_APPROVAL"
        supported = env == contract.environment or (goal == "bounded_research" and env == "KALI")
        if goal == "bounded_research" and (preferred_tool == "UNRESOLVED" or (env == "KALI" and preferred_tool == "browser") or (env == "MACOS" and preferred_tool == "burp")):
            supported = False
        return TaskPlan(goal, target, env, contract.capability, scope, contract.expected_output, supported, url.group(0) if url else "",
                        6 if "ipv6" in words else 4 if "ipv4" in words else None, interface.group(0) if interface else None, preferred_tool)
    expectations = {"network_devices": "Discovered neighboring devices, with ownership/scope and evidence per device",
        "public_address": "Externally observed public egress address", "network_routes": "Routing/gateway evidence",
        "link_addresses": "Link-layer hardware addresses", "active_web_test": "Independently validated vulnerability evidence",
        "active_discovery": "Explicitly scoped discovery evidence", "terminal_action": "Command-specific evidence",
        "remote_address": "İstenen uzak hedefin adres/DNS kanıtı; Kali'nin kendi IP'leri bu sonucu sağlamaz",
        "address_verification": "Belirtilen adres iddiasının bağımsız karşılaştırılması",
        "address_attribution": "İstenen adresin sahiplik/DNS/konum kanıtı"}
    target = url.group(0) if url else named_host.group(0) if named_host else named_ip.group(0) if named_ip else "UNRESOLVED"
    return TaskPlan(goal, target, environment, goal, "UNAPPROVED", expectations.get(goal, "UNRESOLVED"), False)


def assess_network_result(plan, result):
    """Raw command evidence, not exit code or the runner's completion label."""
    from .terminal_task_runner import parse_ip_brief_output
    interfaces = parse_ip_brief_output(result.stdout)
    valid = []
    for interface in interfaces:
        for address in interface.addresses:
            try:
                ipaddress.ip_interface(address)
                valid.append(address)
            except ValueError:
                pass
    selected = [i for i in interfaces if not plan.expected_interface or i.name == plan.expected_interface]
    selected_addresses = []
    for interface in selected:
        for address in interface.addresses:
            try:
                parsed = ipaddress.ip_interface(address)
                if not plan.expected_ip_family or parsed.version == plan.expected_ip_family:
                    selected_addresses.append(address)
            except ValueError:
                pass
    criteria = {
        "goal_matches_capability": plan.goal == "interface_addresses" and plan.environment == "KALI" and plan.supported,
        "target_and_scope_match": plan.target == "kali-guest" and plan.scope == "LOCAL_GUEST_ONLY" and plan.required_capability == "system.network_summary",
        "fixed_command": result.executable == "/bin/ip" and result.args == ["-brief", "address"],
        "command_succeeded": result.exit_code == 0 and result.status == "COMPLETED",
        "interface_address_evidence": bool(interfaces and valid),
        "requested_interface_and_family": bool(selected and selected_addresses),
    }
    return {"status": "SATISFIED" if all(criteria.values()) else "UNVERIFIED", "goal": plan.goal,
            "criteria": criteria, "observed_interfaces": len(interfaces), "valid_address_count": len(valid),
            "limitation": "Only the Kali guest's own interfaces; no neighboring device discovery or public-IP verification."}
