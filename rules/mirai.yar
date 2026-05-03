rule Mirai_Botnet_Indicators
{
    meta:
        description = "Detect Mirai-like botnet patterns - strict version"
        severity     = "high"
        author       = "Hardened ruleset"
        version      = "2.0"

    strings:
        // Mirai family identifiers — exact binary strings found in samples
        $str_mirai   = "mirai"           ascii wide nocase
        $str_sora    = "SORA"            ascii fullword
        $str_okiru   = "Okiru"           ascii fullword
        $str_masuta  = "Masuta"          ascii fullword
        $str_moobot  = "MOOBOT"          ascii fullword

        // Mirai-specific DDoS attack method names (exact, fullword)
        $atk_udpplain = "udp_plain"      ascii fullword
        $atk_synack   = "syn_ack"        ascii fullword
        $atk_dns      = "dns_flood"      ascii fullword
        $atk_tcp      = "tcp_flood"      ascii fullword

        // Mirai telnet scanner credential strings (exact pairs found in source)
        $cred_root    = "root"           ascii fullword
        $cred_admin   = "admin"          ascii fullword
        $cred_pass1   = "xc3511"         ascii            // Mirai default cred
        $cred_pass2   = "vizxv"          ascii            // Mirai default cred
        $cred_pass3   = "888888"         ascii            // Mirai default cred

        // Mirai watchdog / process-killer strings
        $wdog_disable = "WATCHDOG_DISABLE" ascii
        $kill_proc    = "/proc/net/tcp"  ascii

        // Download-and-execute via raw IP (Mirai drops from IPs, not domains)
        $wget_ip      = /wget\s+http:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\//
        $tftp_ip      = /tftp\s+-g\s+(-r\s+\S+\s+)?[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/

        // Mirai reads CPU info to choose correct architecture payload
        $arch_check   = "/proc/cpuinfo"  ascii

    condition:
        filesize < 1MB and
        (
            // Confirmed family name + at least one attack method
            (1 of ($str_mirai, $str_sora, $str_okiru, $str_masuta, $str_moobot)
             and 1 of ($atk_udpplain, $atk_synack, $atk_dns, $atk_tcp))
            or
            // Known default credentials cluster (3+ = very specific to Mirai)
            (2 of ($cred_pass1, $cred_pass2, $cred_pass3)
             and ($cred_root or $cred_admin))
            or
            // Architecture-aware IP-based dropper
            ($arch_check and ($wget_ip or $tftp_ip))
            or
            // Watchdog disabler + process inspection (process-killing scanner)
            ($wdog_disable and $kill_proc)
        )
}
