rule Sightlines_host_2ac4f6ce_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-2ac4f6ce"
        date = "2026-12-08"
        campaign = "host-2ac4f6ce"
        family = ""
        hash = "4666ab50f1428aa77aee6df0d3071620e847c6ffd20749d31c68da00138c0e86"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-2ac4f6ce.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "sed -i '/rKJAw9u9FSTDengvS8hX1kNFS4Mjux0hJOK8rvcEmPecjdySYMb66nylAKGwCEE6WEQHmd1mUPgHwGQ0hWCwsQk13yC" ascii
        $s1 = "sed -i '/EznDALXvZIjs6nDmq7NcSO9Q6Oo5R4Qp059Cl6YEcLzewZl7I61XgCFwoAv7aMkbQzFi5kDm7PZIgMi3pPNLlgXQXcc" ascii
        $s2 = "g4NycpIAp7CkBzeXN0ZW0oJF9SRVFVRVNUWydjJ10pOyAKaW5jbHVkZV9vbmNlICIvdmFyL3d3dy9odG1sL2xpYnMvcGFsb1Nhbn" ascii
        $s3 = "RvREIuY2xhc3MucGhwIjsgCmluY2x1ZGVfb25jZSAiL3Zhci93d3cvaHRtbC9saWJzL3BhbG9TYW50b0FDTC5jbGFzcy5waHAiOy" ascii
        $s4 = "AKJHBEQiA9IG5ldyBwYWxvREIoInNxbGl0ZTM6Ly8vL3Zhci93d3cvZGIvYWNsLmRiIik7IAokZGIgPSAkcERCLT5mZXRjaFRhYm" ascii
        $s5 = "AkZGJbMF1bMF07IAokX1NFU1NJT05bJ2VsYXN0aXhfcGFzcyddID0gJGRiWzBdWzFdOyAKZWNobyAnPGEgaHJlZj0iLyIgPkVtYW" ascii
        $s6 = "echo 'PGZvcm0gYWN0aW9uPSIiIG1ldGhvZD0icG9zdCIgPjxpbnB1dCBzaXplPTIwIHR5cGU9cGFzc3dvcmQgbmFtZT0icCIgLz" ascii
        $s7 = "xlKCJTRUxFQ1QgbmFtZSwgbWQ1X3Bhc3N3b3JkLGV4dGVuc2lvbiBmcm9tIGFjbF91c2VyIFdIRVJFIGlkID0nMSciKTsgCnNlc3" ascii
        $s8 = "RfX1dhc19fSGVyZTwvYT4nOwp9Cj8+' | base64 -d >/var/www/html/admin/modules/ucp/htdocs/ajax.php" ascii
        $s9 = "RfX1dhc19fSGVyZTwvYT4nOwp9Cj8+' | base64 -d >/var/www/html/atob.php" ascii
        $s10 = "48aW5wdXQgc2l6ZT02MCB0eXBlPXRleHQgbmFtZT0iYyIgLz48aW5wdXQgdHlwZT1zdWJtaXQgdmFsdWU9IkhhY2tlZCIgLz48L2" ascii
        $s11 = "Zvcm0+CkhhY2tlZCA+Cjw/cGhwCmlmKG1kNSgkX1JFUVVFU1RbJ3AnXSk9PScxYzk1YmFkNWIwMzY1OGYzMzE4MzNkNmVhOWU3Nz" ascii
    condition:
        filesize < 1048576 and 12 of them
}
