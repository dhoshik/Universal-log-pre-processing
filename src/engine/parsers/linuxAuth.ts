/**
 * @license
 * Linux Authentication & Security Log Parser (auth.log / secure / audit)
 * ULPF - SIH26156 NTRO
 */

import { ParsedRawFields } from '../../types/ulpf';

export class LinuxAuthParser {
  /**
   * Parse Linux authentication logs
   * e.g. Nov 01 04:22:19 server-01 sshd[28491]: Failed password for root from 192.168.1.150 port 52314 ssh2
   * e.g. Nov 01 04:23:45 server-01 sshd[28495]: Accepted publickey for ubuntu from 10.0.1.25 port 49152 ssh2: RSA SHA256:...
   * e.g. Nov 01 05:10:02 server-01 sudo:   admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/systemctl restart nginx
   */
  public static parseLine(line: string): ParsedRawFields | null {
    const trimmed = line.trim();
    if (!trimmed) return null;

    // Pattern 1: sshd failed password
    const sshFailedMatch = trimmed.match(/(?:([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+)?(\S+)\s+sshd\[(\d+)\]:\s*Failed\s+password\s+for\s+(?:invalid\s+user\s+)?([a-zA-Z0-9_\-\.]+)\s+from\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+port\s+(\d+)\s+(.*)/i);
    if (sshFailedMatch) {
      return {
        timestamp: sshFailedMatch[1],
        hostname: sshFailedMatch[2],
        username: sshFailedMatch[4],
        source_ip: sshFailedMatch[5],
        source_port: parseInt(sshFailedMatch[6], 10),
        protocol: 'SSH',
        event_type: 'ssh_authentication_failed',
        action: 'FAILURE',
        severity: sshFailedMatch[4] === 'root' ? 'HIGH' : 'MEDIUM',
        message: `Failed SSH login attempt for user '${sshFailedMatch[4]}' from ${sshFailedMatch[5]}`,
        raw_fields: {
          pid: sshFailedMatch[3],
          user: sshFailedMatch[4],
          ip: sshFailedMatch[5],
          port: sshFailedMatch[6],
          auth_method: sshFailedMatch[7]
        }
      };
    }

    // Pattern 2: sshd accepted password or publickey
    const sshAcceptedMatch = trimmed.match(/(?:([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+)?(\S+)\s+sshd\[(\d+)\]:\s*Accepted\s+(password|publickey)\s+for\s+([a-zA-Z0-9_\-\.]+)\s+from\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+port\s+(\d+)\s+(.*)/i);
    if (sshAcceptedMatch) {
      return {
        timestamp: sshAcceptedMatch[1],
        hostname: sshAcceptedMatch[2],
        username: sshAcceptedMatch[5],
        source_ip: sshAcceptedMatch[6],
        source_port: parseInt(sshAcceptedMatch[7], 10),
        protocol: 'SSH',
        event_type: 'ssh_authentication_successful',
        action: 'SUCCESS',
        severity: 'LOW',
        message: `Successful SSH login for user '${sshAcceptedMatch[5]}' via ${sshAcceptedMatch[4]} from ${sshAcceptedMatch[6]}`,
        raw_fields: {
          pid: sshAcceptedMatch[3],
          method: sshAcceptedMatch[4],
          user: sshAcceptedMatch[5],
          ip: sshAcceptedMatch[6],
          port: sshAcceptedMatch[7]
        }
      };
    }

    // Pattern 3: sudo command execution
    const sudoMatch = trimmed.match(/(?:([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+)?(\S+)\s+sudo:\s+([a-zA-Z0-9_\-\.]+)\s+:\s+(?:TTY=[^;]+;\s*)?(?:PWD=[^;]+;\s*)?USER=([a-zA-Z0-9_\-\.]+)\s*;\s*COMMAND=(.*)/i);
    if (sudoMatch) {
      return {
        timestamp: sudoMatch[1],
        hostname: sudoMatch[2],
        username: sudoMatch[3],
        event_type: 'sudo_execution',
        action: 'SUCCESS',
        severity: 'INFORMATIONAL',
        message: `User '${sudoMatch[3]}' executed privileged command '${sudoMatch[5].trim()}' as '${sudoMatch[4]}'`,
        raw_fields: {
          invoking_user: sudoMatch[3],
          target_user: sudoMatch[4],
          command: sudoMatch[5].trim()
        }
      };
    }

    // Pattern 4: Generic pam_unix authentication failure
    const pamFailure = trimmed.match(/(?:([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+)?(\S+)\s+([^:]+):\s*pam_unix\([^)]+\):\s*authentication\s+failure;\s*(.*)/i);
    if (pamFailure) {
      const details = pamFailure[4];
      const userM = details.match(/user=([a-zA-Z0-9_\-\.]+)/i);
      const rhostM = details.match(/rhost=([^\s;]+)/i);

      return {
        timestamp: pamFailure[1],
        hostname: pamFailure[2],
        username: userM ? userM[1] : undefined,
        source_ip: rhostM ? rhostM[1] : undefined,
        event_type: 'pam_auth_failure',
        action: 'FAILURE',
        severity: 'MEDIUM',
        message: `PAM authentication failure for user '${userM ? userM[1] : 'unknown'}'`,
        raw_fields: {
          service: pamFailure[3],
          details
        }
      };
    }

    return null;
  }
}
