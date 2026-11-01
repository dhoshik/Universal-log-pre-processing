/**
 * @license
 * Realistic Sample Log Datasets for All 9 Formats
 * ULPF - SIH26156 NTRO
 */

import { LogFormat, LogSourceType } from '../types/ulpf';

export interface SampleDataset {
  id: string;
  title: string;
  sourceType: LogSourceType;
  format: LogFormat;
  description: string;
  sampleText: string;
  recordCount: number;
}

export const SAMPLE_DATASETS: SampleDataset[] = [
  {
    id: 'sample_firewall_asa',
    title: 'Cisco ASA Enterprise Firewall Logs',
    sourceType: 'firewall',
    format: 'Firewall_ASA',
    description: 'Perimeter firewall ACL drop alerts, connection teardowns, and permitted inbound HTTPS sessions.',
    recordCount: 5,
    sampleText: `%ASA-4-106023: Deny tcp src outside:198.51.100.23/49152 dst inside:192.168.1.100/443 by access-group "OUTSIDE-IN" [0x0, 0x0]
%ASA-2-106001: Inbound TCP connection denied from 203.0.113.88/61234 to 10.0.0.15/22 flags SYN on interface outside
%ASA-6-302013: Built inbound TCP connection 987654 for outside:203.0.113.15/51234 (203.0.113.15/51234) to inside:10.0.0.5/80 (10.0.0.5/80)
%ASA-6-302014: Teardown TCP connection 987654 for outside:203.0.113.15/51234 to inside:10.0.0.5/80 duration 0:00:15 bytes 14320 TCP FINs
%ASA-4-106023: Deny udp src outside:185.220.101.5/53412 dst inside:192.168.1.25/53 by access-group "OUTSIDE-IN" [0x0, 0x0]`
  },

  {
    id: 'sample_linux_auth',
    title: 'Linux Authentication Logs (/var/log/auth.log)',
    sourceType: 'linux_auth',
    format: 'Linux_Auth',
    description: 'SSH daemon brute-force password failures, root login attempts, and privileged sudo executions.',
    recordCount: 5,
    sampleText: `Nov  1 04:22:19 bastion-01 sshd[28491]: Failed password for root from 192.168.1.150 port 52314 ssh2
Nov  1 04:22:23 bastion-01 sshd[28492]: Failed password for invalid user admin from 192.168.1.150 port 52318 ssh2
Nov  1 04:22:27 bastion-01 sshd[28493]: Failed password for root from 192.168.1.150 port 52322 ssh2
Nov  1 04:23:45 bastion-01 sshd[28495]: Accepted publickey for secops from 10.0.1.25 port 49152 ssh2: RSA SHA256:7mN8x...
Nov  1 05:10:02 bastion-01 sudo:   secops : TTY=pts/0 ; PWD=/home/secops ; USER=root ; COMMAND=/bin/systemctl restart iptables`
  },

  {
    id: 'sample_apache_access',
    title: 'Apache Web Server Access Logs (CLF)',
    sourceType: 'apache_access',
    format: 'Combined_Log_Format',
    description: 'HTTP requests with regular browsing, API calls, and a web application SQL injection probe.',
    recordCount: 4,
    sampleText: `192.168.1.45 - - [01/Nov/2026:10:14:22 +0000] "GET /index.html HTTP/1.1" 200 4521 "https://portal.ntro.gov.in" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
203.0.113.195 - - [01/Nov/2026:10:15:01 +0000] "GET /search.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 403 742 "-" "sqlmap/1.6.4#stable"
10.0.0.88 - analyst_raj [01/Nov/2026:10:15:33 +0000] "POST /api/v1/auth/verify HTTP/1.1" 200 312 "https://portal.ntro.gov.in/login" "Mozilla/5.0"
198.51.100.90 - - [01/Nov/2026:10:16:10 +0000] "GET /admin/config.php HTTP/1.1" 401 512 "-" "Python-urllib/3.10"`
  },

  {
    id: 'sample_nginx_access',
    title: 'Nginx Access Logs with Traversal Probe',
    sourceType: 'nginx_access',
    format: 'Combined_Log_Format',
    description: 'Nginx reverse proxy access logs including standard asset requests and directory path traversal attempts.',
    recordCount: 4,
    sampleText: `10.0.2.14 - - [01/Nov/2026:11:00:01 +0000] "GET /assets/style.css HTTP/1.1" 200 12044 "https://ulpf.ntro.in" "Mozilla/5.0"
185.220.101.44 - - [01/Nov/2026:11:00:15 +0000] "GET /static/../../etc/passwd HTTP/1.1" 403 548 "-" "Nikto/2.1.6"
10.0.2.14 - devops [01/Nov/2026:11:01:20 +0000] "POST /deploy/webhook HTTP/1.1" 200 89 "-" "GitLab/16.2"
198.51.100.12 - - [01/Nov/2026:11:02:05 +0000] "GET /healthz HTTP/1.1" 200 15 "-" "Kube-Probe/1.28"`
  },

  {
    id: 'sample_windows_event',
    title: 'Microsoft Windows Security Event Logs',
    sourceType: 'windows_event',
    format: 'Windows_Event',
    description: 'Windows Active Directory Security Events: 4625 (Logon Failure), 4624 (Logon Success), 4672 (Special Privileges).',
    recordCount: 4,
    sampleText: `EventID: 4625, Account Name: Administrator, Failure Reason: Unknown user name or bad password, Source Network Address: 192.168.1.88, Source Port: 54120, Time: 2026-11-01T08:30:12Z
EventID: 4625, Account Name: Administrator, Failure Reason: Unknown user name or bad password, Source Network Address: 192.168.1.88, Source Port: 54124, Time: 2026-11-01T08:30:16Z
EventID: 4624, Account Name: Vikram_NTRO, Logon Type: 10, Source Network Address: 10.0.1.55, Source Port: 58210, Time: 2026-11-01T08:31:00Z
EventID: 4672, Account Name: Vikram_NTRO, Privilege List: SeSecurityPrivilege SeBackupPrivilege, Time: 2026-11-01T08:31:01Z`
  },

  {
    id: 'sample_cef',
    title: 'ArcSight CEF (Common Event Format)',
    sourceType: 'cef',
    format: 'CEF',
    description: 'Security gateway CEF events capturing network intrusion alerts, malware blocks, and port sweeps.',
    recordCount: 3,
    sampleText: `CEF:0|CheckPoint|VPN-1 & FireWall-1|9.0|drop|Drop Packet|High|src=198.51.100.77 dst=10.0.0.25 spt=49812 dpt=22 proto=TCP act=drop msg=Firewall rule #14 blocked unauthorized SSH
CEF:0|PaloAltoNetworks|PAN-OS|10.2.0|threat|Vulnerability Exploit Detected|Critical|src=203.0.113.44 dst=192.168.1.200 spt=58912 dpt=80 proto=TCP act=alert msg=Apache Log4j RCE probe detected
CEF:0|TrendMicro|DeepSecurity|12.0|allow|Anti-Malware Clean|Low|src=10.0.1.10 dst=10.0.1.200 spt=445 dpt=445 proto=SMB act=allow suser=operator msg=Inbound file scanned clean`
  },

  {
    id: 'sample_leef',
    title: 'IBM QRadar LEEF (Log Event Extended Format)',
    sourceType: 'leef',
    format: 'LEEF',
    description: 'QRadar LEEF 1.0/2.0 events with tab-separated attributes for SIEM analytics.',
    recordCount: 3,
    sampleText: `LEEF:1.0|Fortinet|FortiGate|6.4.2|32001|src=198.51.100.99\tdst=10.0.0.12\tsrcPort=52110\tdstPort=3389\tproto=TCP\taction=deny\tmsg=RDP brute force attack blocked
LEEF:2.0|CyberArk|PrivilegeCloud|13.0|VaultLogin|x09|usrName=admin_aditi\tsrc=10.0.4.15\tdst=10.0.0.5\tstatus=SUCCESS\tsev=3\tmsg=Privileged access session initiated
LEEF:1.0|Suricata|NIDS|6.0|ET-SCAN|src=203.0.113.18\tdst=192.168.1.1\tsrcPort=41239\tdstPort=443\tproto=TCP\taction=ALERT\tsev=8\tmsg=Possible Nmap SYN scan detected`
  },

  {
    id: 'sample_syslog',
    title: 'Syslog RFC 5424 & RFC 3164 Stream',
    sourceType: 'syslog',
    format: 'Syslog_RFC5424',
    description: 'Standard modern Syslog RFC 5424 facility messages from kernel, systemd and authentication servers.',
    recordCount: 3,
    sampleText: `<34>1 2026-11-01T09:12:00.000Z ntro-edge-router01 kernel - - [meta sequence="1001"] Port scan detected from IP 185.220.101.9 on interface eth0
<86>1 2026-11-01T09:13:45.120Z core-switch02 authpriv 4120 - - Accepted password for sysadmin from 10.0.0.98 port 51200
<13>1 2026-11-01T09:15:00.000Z dns-primary named 892 - - client @0x7f88 192.168.1.112#59124 (ntro.gov.in): query: ntro.gov.in IN A +E(0)K (10.0.0.1)`
  },

  {
    id: 'sample_json_app',
    title: 'Cloud Application Structured JSON Logs',
    sourceType: 'json_app',
    format: 'JSON',
    description: 'Structured JSON event objects from microservice security middleware with request IDs and levels.',
    recordCount: 3,
    sampleText: `{"timestamp":"2026-11-01T09:30:15Z","level":"ERROR","service":"auth-service","src_ip":"198.51.100.5","action":"FAILURE","username":"finance_analyst","message":"Invalid HMAC signature in bearer token","request_id":"req-99120"}
{"timestamp":"2026-11-01T09:31:00Z","level":"INFO","service":"payment-gateway","src_ip":"10.0.1.50","dst_ip":"10.0.0.100","src_port":49120,"dst_port":443,"action":"ALLOW","protocol":"TCP","message":"Encrypted transaction payload processed"}
{"timestamp":"2026-11-01T09:32:45Z","level":"CRITICAL","service":"waf-proxy","src_ip":"203.0.113.67","url":"/admin/db_dump.sql","action":"DENY","status_code":403,"message":"Blocked unauthorized sensitive database dump request"}`
  },

  {
    id: 'sample_csv_firewall',
    title: 'CSV Firewall Traffic Matrix Export',
    sourceType: 'csv_firewall',
    format: 'CSV',
    description: 'Exported comma-separated table of firewall connection flow records with IP addresses and verdicts.',
    recordCount: 4,
    sampleText: `timestamp,source_ip,source_port,destination_ip,destination_port,protocol,action,severity,message
2026-11-01T10:00:01Z,198.51.100.33,51420,10.0.0.5,443,TCP,ALLOW,INFORMATIONAL,Permitted egress HTTPS
2026-11-01T10:00:15Z,203.0.113.99,61230,192.168.1.10,22,TCP,DENY,HIGH,Blocked external SSH attempt
2026-11-01T10:01:05Z,10.0.1.20,49152,10.0.2.50,5432,TCP,ALLOW,INFORMATIONAL,Internal PostgreSQL query connection
2026-11-01T10:02:11Z,185.220.101.7,59100,192.168.1.1,8080,TCP,DENY,CRITICAL,Blocked unauthorized proxy scan`
  }
];
