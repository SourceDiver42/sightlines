rule Sightlines_tlsh_1d69c496_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1d69c496"
        date = "2026-12-23"
        campaign = "tlsh-1d69c496"
        family = "coinminer"
        hash = "026120f91c14e1de96e114f30710a45a456b35ed5518fd55e779a8f9116d0b4a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1d69c496.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "WluaW5nICJyZWR0YWlsIgogIFBST0NFU1NfUEFUSD0kKGVjaG8gIiRDUk9OX0pPQiIgfCBhd2sgJ3tmb3IoaT0xO2k8PU5GO2krK" ascii
        $s1 = "W8gcGlkPSkKCiAgIyBLaWxsIHRoZSB0b3AgQ1BVLWNvbnN1bWluZyBwcm9jZXNzIGFuZCBpdHMgY2hpbGRyZW4KICBraWxsIC05I" ascii
        $s2 = "FUtY29uc3VtaW5nIHByb2Nlc3MgUElEOiAkVE9QX1BJRCIKCiAgIyBGaW5kIGFsbCBjaGlsZCBwcm9jZXNzZXMgb2YgdGhlIHRvc" ascii
        $s3 = "yBHZXQgdGhlIFBJRCBvZiB0aGUgdG9wIENQVS1jb25zdW1pbmcgcHJvY2VzcwogIFRPUF9QSUQ9JCh0b3AgLWIgLW4xIHwgc2VkI" ascii
        $s4 = "WxsIHRoZSB0b3AgQ1BVLWNvbnN1bWluZyBwcm9jZXNzIGFuZCBpdHMgY2hpbGRyZW4KICBraWxsIC05ICIkVE9QX1BJRCIKICBlY" ascii
        $s5 = "XNzZXMgb2YgdGhlIHRvcCBDUFUtY29uc3VtaW5nIHByb2Nlc3MKICBDSElMRF9QSURTPSQocHMgLS1wcGlkICIkVE9QX1BJRCIgL" ascii
        $s6 = "nJvbSB0aGUgY3JvbnRhYiBlbnRyeSBjb250YWluaW5nICJyZWR0YWlsIgogIFBST0NFU1NfUEFUSD0kKGVjaG8gIiRDUk9OX0pPQ" ascii
        $s7 = "gogIGVjaG8gIlRvcCBDUFUtY29uc3VtaW5nIHByb2Nlc3MgUElEOiAkVE9QX1BJRCIKCiAgIyBGaW5kIGFsbCBjaGlsZCBwcm9jZ" ascii
        $s8 = "#echo \"IyEvYmluL3NoCgojIENoZWNrIGlmICJyZWR0YWlsIiBleGlzdHMgaW4gdGhlIGNyb250YWIKQ1JPTl9KT0I9JChjcm9ud" ascii
        $s9 = "iIgfCBhd2sgJ3tmb3IoaT0xO2k8PU5GO2krKykgaWYoJGkgfiAvcmVkdGFpbC8pIHByaW50ICRpfScpCgogIGlmIFsgLXogIiRQU" ascii
        $s10 = "gplbHNlCiAgZWNobyAiJ3JlZHRhaWwnIG5vdCBmb3VuZCBpbiBjcm9udGFiLiBFeGl0aW5nIHNjcmlwdC4iCmZpCg==\" | base6" ascii
        $s11 = "CBDUFUtY29uc3VtaW5nIHByb2Nlc3MKICBDSElMRF9QSURTPSQocHMgLS1wcGlkICIkVE9QX1BJRCIgLW8gcGlkPSkKCiAgIyBLa" ascii
    condition:
        filesize < 1048576 and 12 of them
}
