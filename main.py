
import argparse
import json
import sys

from pathlib import Path

from firewall.engine import FirewallEngine
from settings import ENGINE_OPTIONS
from firewall.rules import DEFAULT_POLICY, FirewallRule
from firewall.policy_manager import PolicyManager
from firewall.policy_analyzer import PolicyAnalyzer

from audit.event_logger import EventLogger
from audit.event_correlator import EventCorrelator
from audit.incident_manager import IncidentManager

from security.threat_intelligence import ThreatIntelligence


BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config" / "rules.json"
DATABASE_FILE = BASE_DIR / "data" / "pyguard.db"


# ============================================================
# SHARED SERVICES
# ============================================================

def load_configuration():
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not CONFIG_FILE.exists():
        CONFIG_FILE.write_text(
            json.dumps({"rules": []}, indent=4),
            encoding="utf-8"
        )

    try:
        with CONFIG_FILE.open("r", encoding="utf-8") as file:
            configuration = json.load(file)

        if not isinstance(configuration, dict):
            raise ValueError("Configuration must be a JSON object")

        if not isinstance(configuration.get("rules"), list):
            raise ValueError("Configuration must contain a rules list")

        return configuration

    except (json.JSONDecodeError, ValueError) as error:
        print(f"[ERROR] Invalid configuration: {error}")
        sys.exit(1)


def create_rule(rule_data):
    return FirewallRule(
        action=rule_data["action"],
        protocol=rule_data.get("protocol", "ANY"),
        source_ip=rule_data.get("source_ip", "ANY"),
        destination_ip=rule_data.get("destination_ip", "ANY"),
        source_port=rule_data.get("source_port"),
        destination_port=rule_data.get("destination_port"),
        connection_state=rule_data.get("connection_state", "ANY")
    )


def create_engine():
    configuration = load_configuration()

    engine = FirewallEngine(
        threat_detection=True,
        auto_block=True,
        **ENGINE_OPTIONS
    )

    try:
        for rule_data in configuration["rules"]:
            engine.add_rule(create_rule(rule_data))

    except (KeyError, TypeError, ValueError) as error:
        print(f"[ERROR] Could not load firewall rules: {error}")
        sys.exit(1)

    return engine


def get_logger():
    return EventLogger(str(DATABASE_FILE))


def get_policy_manager():
    return PolicyManager(CONFIG_FILE)


def get_incident_manager():
    return IncidentManager(DATABASE_FILE)


def get_threat_intelligence():
    return ThreatIntelligence(str(DATABASE_FILE))


# ============================================================
# FIREWALL RULES
# ============================================================

def command_list_rules():
    configuration = load_configuration()

    print("\n========== PYGUARD FIREWALL RULES ==========\n")

    if not configuration["rules"]:
        print("No firewall rules configured.")
        return

    for index, rule in enumerate(configuration["rules"], start=1):
        print(f"Rule #{index}")
        print(f"  Action:           {rule['action']}")
        print(f"  Protocol:         {rule.get('protocol', 'ANY')}")
        print(f"  Source IP:        {rule.get('source_ip', 'ANY')}")
        print(f"  Destination IP:   {rule.get('destination_ip', 'ANY')}")
        print(f"  Source port:      {rule.get('source_port', 'ANY')}")
        print(f"  Destination port: {rule.get('destination_port', 'ANY')}")
        print(f"  Connection state: {rule.get('connection_state', 'ANY')}")
        print()


def command_add_rule(args):
    configuration = load_configuration()

    rule_data = {
        "action": args.action,
        "protocol": args.protocol,
        "source_ip": args.source_ip,
        "destination_ip": args.destination_ip,
        "source_port": args.source_port,
        "destination_port": args.destination_port,
        "connection_state": args.state
    }

    try:
        create_rule(rule_data)
    except (ValueError, TypeError) as error:
        print(f"[ERROR] Invalid firewall rule: {error}")
        return

    configuration["rules"].append(rule_data)
    previous = get_policy_manager().save(configuration)
    print(f'Previous configuration saved to {previous}')

    print("[SUCCESS] Firewall rule added.")
    print(f"Rule number: {len(configuration['rules'])}")


# ============================================================
# POLICY MANAGEMENT
# ============================================================

def command_policy_validate():
    try:
        result = get_policy_manager().validate()

        print("\n========== POLICY VALIDATION ==========\n")
        print("[SUCCESS] Policy is valid.")
        print(f"Total rules:    {result['rule_count']}")
        print(f"Compiled rules: {result['compiled_count']}")

    except (ValueError, TypeError, KeyError, AttributeError,
            FileNotFoundError) as error:
        print(f"\n[ERROR] Policy validation failed: {error}")


def command_policy_preview():
    try:
        compiled_rules = get_policy_manager().preview()

        print("\n========== NFTABLES POLICY PREVIEW ==========\n")

        print("Scope: incoming IPv4 on the selected interface.")
        print("Temporary IP blocks take priority over configured rules.")
        if not compiled_rules:
            print("No configured rules.")

        for index, rule in enumerate(compiled_rules, start=1):
            print(f"{index}. {rule}")

        print("Unmatched established/related traffic: ALLOW")
        print(f"Default for other unmatched traffic: {DEFAULT_POLICY}")
        print("\n[INFO] Preview only. No system firewall changes were made.")

    except (ValueError, TypeError, KeyError, AttributeError,
            FileNotFoundError) as error:
        print(f"\n[ERROR] Could not generate policy preview: {error}")


def command_policy_status():
    try:
        result = get_policy_manager().status()

        print("\n========== PYGUARD POLICY STATUS ==========\n")
        print(f"Configuration: {result['configuration']}")
        print(f"Total rules:   {result['total_rules']}")
        print(f"ALLOW rules:   {result['allow_rules']}")
        print(f"BLOCK rules:   {result['block_rules']}")
        print(f"Default:       {DEFAULT_POLICY}")
        print("\nPolicy source: JSON configuration")
        print("Kernel status: Not checked by this command.")

    except (ValueError, TypeError, FileNotFoundError) as error:
        print(f"\n[ERROR] Could not read policy status: {error}")


def command_policy_analyze():
    try:
        rules = get_policy_manager().load_rules()
        report = PolicyAnalyzer(rules).analyze()

        print("\n========== PYGUARD POLICY ANALYSIS ==========\n")
        print(f"Total rules:    {report['total_rules']}")
        print(f"Total findings: {report['total_findings']}")

        if not report["findings"]:
            print("\n[SUCCESS] No policy issues detected.")
            return

        for index, finding in enumerate(report["findings"], start=1):
            print(f"\n[{index}] {finding['type']}")
            print(f"Severity:    {finding['severity']}")
            print(f"Description: {finding['description']}")

            if "shadowed_by" in finding:
                print(f"Shadowed by: Rule #{finding['shadowed_by']}")

            if "duplicate_of" in finding:
                print(f"Duplicate of: Rule #{finding['duplicate_of']}")

    except (ValueError, TypeError, KeyError, AttributeError,
            FileNotFoundError) as error:
        print(f"\n[ERROR] Policy analysis failed: {error}")


# ============================================================
# PACKET SIMULATION
# ============================================================

def command_simulate(args):
    engine = create_engine()
    logger = get_logger()

    packet = {
        "source_ip": args.source_ip,
        "destination_ip": args.destination_ip,
        "source_port": args.source_port,
        "destination_port": args.destination_port,
        "protocol": args.protocol,
        "tcp_flags": args.tcp_flags
    }

    try:
        result = engine.evaluate(packet)
    except (ValueError, TypeError) as error:
        print(f"[ERROR] Packet evaluation failed: {error}")
        return

    logger.log_event(result)

    print("\n========== PYGUARD PACKET ANALYSIS ==========")
    print(f"Source IP:        {args.source_ip}")
    print(f"Destination IP:   {args.destination_ip}")
    print(f"Source port:      {args.source_port}")
    print(f"Destination port: {args.destination_port}")
    print(f"Protocol:         {args.protocol}")
    print(f"Connection state: {result['connection_state']}")

    print("\n========== FIREWALL DECISION ==========")
    print(f"Decision: {result['action']}")
    print(f"Reason:   {result['reason']}")

    if result["alerts"]:
        print("\n========== SECURITY ALERTS ==========")

        for alert in result["alerts"]:
            print(f"Threat:      {alert['threat_type']}")
            print(f"Source IP:   {alert['source_ip']}")
            print(f"Description: {alert['description']}")

    if result["blocked"]:
        print("\n[SECURITY] Source IP is temporarily blocked.")

    print("\n[DATABASE] Event successfully recorded.")


# ============================================================
# SECURITY EVENTS AND CORRELATION
# ============================================================

def command_events(args):
    events = get_logger().get_events(limit=args.limit)

    print("\n========== RECENT SECURITY EVENTS ==========\n")

    if not events:
        print("No security events found.")
        return

    for event in events:
        print(f"Event ID:    {event['id']}")
        print(f"Timestamp:   {event['timestamp']}")
        print(f"Source IP:   {event['source_ip']}")
        print(f"Destination: {event['destination_ip']}")
        print(f"Protocol:    {event['protocol']}")
        print(f"Action:      {event['action']}")
        print(f"Reason:      {event['reason']}")
        print(f"Threat:      {event['threat_type'] or 'None'}")
        print("-" * 45)


def generate_correlation_report(args):
    events = get_logger().get_events(limit=args.limit)

    return EventCorrelator(
        events,
        window_seconds=args.window,
        port_scan_threshold=args.port_threshold,
        connection_threshold=args.connection_threshold,
        blocked_threshold=args.blocked_threshold
    ).correlate()


def command_correlate(args):
    report = generate_correlation_report(args)

    print("\n========== PYGUARD EVENT CORRELATION ==========\n")
    print(f"Events analyzed:  {report['events_analyzed']}")
    print(f"Sources analyzed: {report['sources_analyzed']}")
    print(f"Incidents found:  {report['total_incidents']}")
    print(f"Time window:      {args.window} seconds")

    if not report["incidents"]:
        print("\n[SUCCESS] No suspicious correlation patterns detected.")
        return

    for index, incident in enumerate(report["incidents"], start=1):
        print(f"\nIncident #{index}")
        print(f"Type:        {incident['type']}")
        print(f"Severity:    {incident['severity']}")
        print(f"Source IP:   {incident['source_ip']}")
        print(f"Event count: {incident['event_count']}")
        print(f"Description: {incident['description']}")


# ============================================================
# INCIDENT MANAGEMENT
# ============================================================

def command_incidents_create(args):
    try:
        report = generate_correlation_report(args)
        result = get_incident_manager().create_from_report(report)

        print("\n========== INCIDENT CREATION ==========\n")
        print(f"Correlation findings: {report['total_incidents']}")
        print(f"New incidents:        {result['created']}")
        print(f"Updated incidents:    {result['updated']}")

    except (ValueError, TypeError, KeyError) as error:
        print(f"[ERROR] Incident creation failed: {error}")


def command_incidents_list(args):
    try:
        incidents = get_incident_manager().list_incidents(
            status=args.status,
            limit=args.limit
        )

        print("\n========== PYGUARD INCIDENT REGISTER ==========\n")

        if not incidents:
            print("No incidents found.")
            return

        for incident in incidents:
            print(f"Incident ID: {incident['id']}")
            print(f"Source IP:   {incident['source_ip']}")
            print(f"Type:        {incident['incident_type']}")
            print(f"Severity:    {incident['severity']}")
            print(f"Status:      {incident['status']}")
            print(f"Assigned to: {incident['assigned_to'] or 'Unassigned'}")
            print(f"Events:      {incident['event_count']}")
            print(f"Updated:     {incident['updated_at']}")
            print("-" * 50)

    except ValueError as error:
        print(f"[ERROR] {error}")


def command_incidents_show(args):
    incident = get_incident_manager().get_incident(args.incident_id)

    if incident is None:
        print(f"[ERROR] Incident #{args.incident_id} not found.")
        return

    print(f"\n========== INCIDENT #{incident['id']} ==========\n")
    print(f"Source IP:   {incident['source_ip']}")
    print(f"Type:        {incident['incident_type']}")
    print(f"Severity:    {incident['severity']}")
    print(f"Status:      {incident['status']}")
    print(f"Assigned to: {incident['assigned_to'] or 'Unassigned'}")
    print(f"Events:      {incident['event_count']}")
    print(f"Description: {incident['description']}")
    print(f"Created:     {incident['created_at']}")
    print(f"Updated:     {incident['updated_at']}")

    print("\n========== INVESTIGATION HISTORY ==========\n")

    if not incident["history"]:
        print("No history available.")
        return

    for entry in incident["history"]:
        print(f"Action:    {entry['action']}")
        print(f"Old value: {entry['old_value'] or 'None'}")
        print(f"New value: {entry['new_value'] or 'None'}")
        print(f"Time:      {entry['changed_at']}")
        print("-" * 40)


def command_incidents_update(args):
    try:
        incident = get_incident_manager().update_incident(
            incident_id=args.incident_id,
            status=args.status,
            severity=args.severity,
            assigned_to=args.assigned_to
        )

        print(f"\n[SUCCESS] Incident #{incident['id']} updated.")
        print(f"Status:      {incident['status']}")
        print(f"Severity:    {incident['severity']}")
        print(f"Assigned to: {incident['assigned_to'] or 'Unassigned'}")

    except ValueError as error:
        print(f"[ERROR] Could not update incident: {error}")


def command_incidents_enrich(args):
    incident = get_incident_manager().get_incident(args.incident_id)

    if incident is None:
        print(f"[ERROR] Incident #{args.incident_id} not found.", file=sys.stderr)
        return 1

    try:
        address = ThreatIntelligence.validate_public_ip(incident["source_ip"])
    except ValueError:
        print(f"[SKIPPED] Incident #{args.incident_id}: source IP is not a public unicast address.")
        return 0

    try:
        result = get_threat_intelligence().lookup(address)
    except (RuntimeError, ValueError) as error:
        print(f"[ERROR] IP reputation lookup failed: {error}", file=sys.stderr)
        return 1

    score = result.get("abuseConfidenceScore")
    reports = result.get("totalReports")
    score_display = f"{score}%" if score is not None else "Unknown"
    reports_display = reports if reports is not None else "Unknown"
    source = "SQLite cache" if result.get("cached") else "Live API"

    print(f"Incident #{args.incident_id} | Source IP: {address}")
    print("Provider: AbuseIPDB")
    print(f"Abuse score: {score_display}")
    print(f"Total reports: {reports_display}")
    print(f"Result source: {source}")
    return 0


# ============================================================
# THREAT INTELLIGENCE
# ============================================================

def command_intel_lookup(args):
    try:
        intelligence = get_threat_intelligence()

        result = intelligence.lookup(
            args.ip,
            force_refresh=args.refresh
        )

        score = result.get("abuseConfidenceScore", 0)
        reports = result.get("totalReports", 0)

        if score >= 75:
            risk = "CRITICAL"
        elif score >= 50:
            risk = "HIGH"
        elif score >= 25:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        print("\n========== PYGUARD THREAT INTELLIGENCE ==========\n")
        print(f"Provider:          AbuseIPDB")
        print(f"IP address:        {args.ip}")
        print(f"Abuse score:       {score}%")
        print(f"Total reports:     {reports}")
        print(f"Risk classification: {risk}")
        print(f"Country:           {result.get('countryCode') or 'Unknown'}")
        print(f"ISP:               {result.get('isp') or 'Unknown'}")
        print(f"Usage type:        {result.get('usageType') or 'Unknown'}")
        print(f"Last reported:     {result.get('lastReportedAt') or 'Unknown'}")

        print(
            f"\nResult source: "
            f"{'SQLite cache' if result.get('cached') else 'Live API'}"
        )

    except (ValueError, RuntimeError) as error:
        print(f"\n[ERROR] Threat intelligence lookup failed: {error}")


def command_intel_cache():
    try:
        intelligence = get_threat_intelligence()
        entries = intelligence.get_cache()

        print("\n========== THREAT INTELLIGENCE CACHE ==========\n")

        if not entries:
            print("No cached intelligence results.")
            return

        for entry in entries:
            print(f"IP address:    {entry['ip_address']}")
            print(f"Abuse score:   {entry['abuse_score']}%")
            print(f"Total reports: {entry['total_reports']}")
            print(f"Country:       {entry['country_code'] or 'Unknown'}")
            print(f"Checked at:    {entry['checked_at']}")
            print(f"Expires at:    {entry['expires_at']}")
            print("-" * 45)

        print(f"\nTotal cached entries: {len(entries)}")

    except (ValueError, RuntimeError) as error:
        print(f"[ERROR] Could not retrieve cache: {error}")


def command_intel_clear_cache():
    try:
        intelligence = get_threat_intelligence()
        deleted = intelligence.clear_cache()

        print("\n========== THREAT INTELLIGENCE CACHE ==========\n")
        print(f"[SUCCESS] Deleted {deleted} cached entries.")

    except (ValueError, RuntimeError) as error:
        print(f"[ERROR] Could not clear cache: {error}")


# ============================================================
# STATISTICS AND INVESTIGATION
# ============================================================

def command_stats():
    statistics = get_logger().get_statistics()

    print("\n========== PYGUARD STATISTICS ==========\n")
    print(f"Total events:   {statistics['total_events']}")
    print(f"Allowed events: {statistics['allowed_events']}")
    print(f"Blocked events: {statistics['blocked_events']}")
    print(f"Threat events:  {statistics['threat_events']}")


def command_investigate(args):
    events = get_logger().search_by_ip(args.ip)

    print(f"\n========== IP INVESTIGATION: {args.ip} ==========\n")

    if not events:
        print("No events found for this IP address.")
        return

    print(f"Total related events: {len(events)}\n")

    for event in events:
        print(f"Event ID:    {event['id']}")
        print(f"Timestamp:   {event['timestamp']}")
        print(f"Source IP:   {event['source_ip']}")
        print(f"Destination: {event['destination_ip']}")
        print(f"Action:      {event['action']}")
        print(f"Reason:      {event['reason']}")
        print(f"Threat:      {event['threat_type'] or 'None'}")
        print("-" * 45)


# ============================================================
# ARGUMENT PARSER
# ============================================================

def build_parser():
    parser = argparse.ArgumentParser(
        prog="pyguard",
        description="PyGuard - Python Network Firewall"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    # RULES
    rules_parser = subparsers.add_parser("rules", help="Manage firewall rules")
    rules_subparsers = rules_parser.add_subparsers(
        dest="rules_command",
        required=True
    )

    rules_subparsers.add_parser("list", help="Display firewall rules")

    add_parser = rules_subparsers.add_parser("add", help="Add a firewall rule")
    add_parser.add_argument("action", choices=["ALLOW", "BLOCK"])
    add_parser.add_argument(
        "--protocol",
        choices=["TCP", "UDP", "ICMP", "ANY"],
        default="ANY"
    )
    add_parser.add_argument("--source-ip", default="ANY")
    add_parser.add_argument("--destination-ip", default="ANY")
    add_parser.add_argument("--source-port", type=int)
    add_parser.add_argument("--destination-port", type=int)
    add_parser.add_argument(
        "--state",
        choices=[
            "ANY", "NEW", "SYN_ACK_RECEIVED",
            "ESTABLISHED", "CLOSING", "CLOSED"
        ],
        default="ANY"
    )

    # POLICY
    policy_parser = subparsers.add_parser("policy", help="Manage firewall policies")
    policy_subparsers = policy_parser.add_subparsers(
        dest="policy_command",
        required=True
    )

    policy_subparsers.add_parser("validate", help="Validate policy")
    policy_subparsers.add_parser("preview", help="Preview nftables policy")
    policy_subparsers.add_parser("status", help="Display policy status")
    policy_subparsers.add_parser("analyze", help="Analyze policy weaknesses")

    policy_subparsers.add_parser('backup', help='Snapshot the current rules')
    restore = policy_subparsers.add_parser('restore', help='Restore validated rules')
    restore.add_argument('filename', help='Filename inside config/backups')

    # SIMULATE
    simulate_parser = subparsers.add_parser("simulate", help="Simulate a network packet")
    simulate_parser.add_argument("--source-ip", required=True)
    simulate_parser.add_argument("--destination-ip", required=True)
    simulate_parser.add_argument("--source-port", type=int)
    simulate_parser.add_argument("--destination-port", type=int)
    simulate_parser.add_argument(
        "--protocol",
        choices=["TCP", "UDP", "ICMP"],
        required=True
    )
    simulate_parser.add_argument("--tcp-flags", default="S")

    # EVENTS
    events_parser = subparsers.add_parser("events", help="Display security events")
    events_parser.add_argument("--limit", type=int, default=20)

    # CORRELATION
    correlate_parser = subparsers.add_parser(
        "correlate",
        help="Correlate security events"
    )
    correlate_parser.add_argument("--limit", type=int, default=1000)
    correlate_parser.add_argument("--window", type=int, default=300)
    correlate_parser.add_argument("--port-threshold", type=int, default=5)
    correlate_parser.add_argument("--connection-threshold", type=int, default=10)
    correlate_parser.add_argument("--blocked-threshold", type=int, default=5)

    # INCIDENTS
    incidents_parser = subparsers.add_parser(
        "incidents",
        help="Manage security incidents"
    )
    incident_subparsers = incidents_parser.add_subparsers(
        dest="incident_command",
        required=True
    )

    create_parser = incident_subparsers.add_parser(
        "create",
        help="Create or update incidents from correlation findings"
    )
    create_parser.add_argument("--limit", type=int, default=1000)
    create_parser.add_argument("--window", type=int, default=300)
    create_parser.add_argument("--port-threshold", type=int, default=5)
    create_parser.add_argument("--connection-threshold", type=int, default=10)
    create_parser.add_argument("--blocked-threshold", type=int, default=5)

    list_parser = incident_subparsers.add_parser(
        "list",
        help="List stored incidents"
    )
    list_parser.add_argument(
        "--status",
        choices=["OPEN", "INVESTIGATING", "RESOLVED", "CLOSED"]
    )
    list_parser.add_argument("--limit", type=int, default=50)

    show_parser = incident_subparsers.add_parser(
        "show",
        help="Display incident details and history"
    )
    show_parser.add_argument("incident_id", type=int)

    enrich_parser = incident_subparsers.add_parser(
        "enrich",
        help="Look up the incident source IP reputation (may contact AbuseIPDB)"
    )
    enrich_parser.add_argument("incident_id", type=int)

    update_parser = incident_subparsers.add_parser(
        "update",
        help="Update incident status, severity or analyst"
    )
    update_parser.add_argument("incident_id", type=int)
    update_parser.add_argument(
        "--status",
        choices=["OPEN", "INVESTIGATING", "RESOLVED", "CLOSED"]
    )
    update_parser.add_argument(
        "--severity",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    )
    update_parser.add_argument("--assigned-to")

    # THREAT INTELLIGENCE
    intel_parser = subparsers.add_parser(
        "intel",
        help="Manage external threat intelligence"
    )

    intel_subparsers = intel_parser.add_subparsers(
        dest="intel_command",
        required=True
    )

    lookup_parser = intel_subparsers.add_parser(
        "lookup",
        help="Check an IP address reputation"
    )
    lookup_parser.add_argument("ip")
    lookup_parser.add_argument(
        "--refresh",
        action="store_true",
        help="Ignore cache and request fresh intelligence"
    )

    intel_subparsers.add_parser(
        "cache",
        help="Display cached intelligence"
    )

    intel_subparsers.add_parser(
        "clear-cache",
        help="Clear cached intelligence"
    )

    # STATISTICS
    subparsers.add_parser("stats", help="Display firewall statistics")

    # INVESTIGATION
    investigate_parser = subparsers.add_parser(
        "investigate",
        help="Investigate an IP address"
    )
    investigate_parser.add_argument("ip")

    return parser


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "rules":
        if args.rules_command == "list":
            command_list_rules()
        elif args.rules_command == "add":
            command_add_rule(args)

    elif args.command == "policy":
        if args.policy_command == "validate":
            command_policy_validate()
        elif args.policy_command == "preview":
            command_policy_preview()
        elif args.policy_command == "status":
            command_policy_status()
        elif args.policy_command == "analyze":
            command_policy_analyze()
        elif args.policy_command == 'backup':
            print('Backup saved:', get_policy_manager().backup())
        elif args.policy_command == 'restore':
            previous = get_policy_manager().restore(args.filename)
            print('Restored configuration. Previous backup:', previous or 'none')

    elif args.command == "simulate":
        command_simulate(args)

    elif args.command == "events":
        if args.limit < 1:
            parser.error("--limit must be positive")
        command_events(args)

    elif args.command == "correlate":
        values = [
            args.limit,
            args.window,
            args.port_threshold,
            args.connection_threshold,
            args.blocked_threshold
        ]

        if min(values) < 1:
            parser.error("Correlation arguments must be positive")

        command_correlate(args)

    elif args.command == "incidents":
        if args.incident_command == "create":
            values = [
                args.limit,
                args.window,
                args.port_threshold,
                args.connection_threshold,
                args.blocked_threshold
            ]

            if min(values) < 1:
                parser.error("Correlation arguments must be positive")

            command_incidents_create(args)

        elif args.incident_command == "list":
            if args.limit < 1:
                parser.error("--limit must be positive")
            command_incidents_list(args)

        elif args.incident_command == "show":
            command_incidents_show(args)

        elif args.incident_command == "enrich":
            if args.incident_id < 1:
                parser.error("incident_id must be positive")
            return command_incidents_enrich(args)

        elif args.incident_command == "update":
            if (
                args.status is None
                and args.severity is None
                and args.assigned_to is None
            ):
                parser.error("Specify at least one incident field to update")

            command_incidents_update(args)

    elif args.command == "intel":
        if args.intel_command == "lookup":
            command_intel_lookup(args)

        elif args.intel_command == "cache":
            command_intel_cache()

        elif args.intel_command == "clear-cache":
            command_intel_clear_cache()

    elif args.command == "stats":
        command_stats()

    elif args.command == "investigate":
        command_investigate(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print(f'[ERROR] {error}', file=sys.stderr)
        sys.exit(1)
