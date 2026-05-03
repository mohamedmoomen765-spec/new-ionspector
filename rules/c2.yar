rule Suspicious_C2_Indicators
{
    meta:
        description = "Detect command and control communication patterns - strict version"
        severity     = "high"
        author       = "Hardened ruleset"
        version      = "2.0"

    strings:
        // Hardcoded IP-based C2 URLs (domain-based URLs are too broad)
        $ip_url      = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(:[0-9]{2,5})?\/[^\s"']{1,128}/

        // Suspicious POST beaconing to an IP (not a hostname)
        $post_ip     = /POST\s+\/[^\s]*\s+HTTP\/1\.[01]\r?\nHost:\s*[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/

        // Hard-coded fake or known-malicious User-Agent strings
        $ua_mirai    = "User-Agent: Go-http-client"
        $ua_generic  = "User-Agent: python-requests"
        $ua_bot      = "User-Agent: curl/7."

        // Base64-encoded shell commands piped to execution
        $b64_exec    = /base64\s+(-d|--decode)\s*[\|>]\s*(bash|sh|\/bin\/(ba)?sh)/

        // curl/wget piping output directly into a shell
        $curl_pipe   = /curl\s+(-s\s+)?https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[^\s]*\s*[\|]\s*(ba)?sh/
        $wget_pipe   = /wget\s+(-q\s+)?-O\s*-\s+https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[^\s]*\s*[\|]\s*(ba)?sh/

    condition:
        filesize < 5MB and
        (
            ($post_ip and (1 of ($ua_mirai, $ua_generic, $ua_bot))) or
            ($ip_url  and $b64_exec) or
            $curl_pipe or
            $wget_pipe
        )
}
