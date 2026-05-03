rule Generic_Botnet_Behavior
{
    meta:
        description = "Detect suspicious botnet behavior - strict version"
        severity     = "medium"
        author       = "Hardened ruleset"
        version      = "2.0"

    strings:
        // Exact download-and-execute patterns used by droppers
        $wget_exec   = /wget\s+http:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\/[^\s]+\s+-O\s+\/tmp\//
        $tftp_get    = /tftp\s+-g\s+-r\s+\S+\s+-l\s+\/tmp\//
        $chmod_exec  = /chmod\s+[0-9]{3,4}\s+\/tmp\//

        // Shell invocation tied to a payload drop (not generic /bin/sh presence)
        $shell_drop  = /\/bin\/sh\s+[\"']?-c[\"']?\s+[\"']?(wget|tftp|curl)/

        // Netcat reverse shell — specific flag combos used in botnets
        $nc_revsh    = /nc\s+(-e\s+\/bin\/(sh|bash)|(-[^ ]*e[^ ]*)\s+\/bin\/(sh|bash))/

        // execve called with /tmp/ path (staging area execution)
        $execve_tmp  = "execve(\"/tmp/"

    condition:
        uint16(0) != 0x5A4D and          // not a Windows PE
        filesize < 2MB and
        (
            ($wget_exec  and $chmod_exec) or
            ($tftp_get   and $chmod_exec) or
            ($nc_revsh   and $execve_tmp) or
            ($shell_drop and $execve_tmp)
        )
}
