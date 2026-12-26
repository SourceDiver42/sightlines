rule Sightlines_imphash_9b43e622_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-9b43e622"
        date = "2026-12-20"
        campaign = "imphash-9b43e622"
        family = ""
        hash = "4b37aa9be1f66e27096da257d46fa680b74e47179f5d2137af82aeca9466d2ef"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-9b43e622.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "INSERT INTO %s.sqlite_schema SELECT*FROM \"%w\".sqlite_schema WHERE type IN('view','trigger') OR(type=" ascii
        $s1 = "SELECT'INSERT INTO %s.'||quote(name)||' SELECT*FROM\"%w\".'||quote(name)FROM %s.sqlite_schema WHERE ty" ascii
        $s2 = "REPLACE INTO %Q.'%q_config' VALUES ('version', %d)" ascii
        $s3 = "non-integer argument passed to function fts5_get_locale()" ascii
        $s4 = "wrong number of arguments to function fts5_get_locale()" ascii
        $s5 = "fts5: 2025-07-30 19:33:53 4d8adfb30e03f9cf27f800a2c1ba3c48fb4ca1b08b0f5ed59a4d5ecbf45e20a3" ascii
        $s6 = "fts5: missing row %lld from content table %s" ascii
        $s7 = "cannot open table with generated columns: %s" ascii
        $s8 = "cannot DELETE from contentless fts5 table: %s" ascii
        $s9 = "contentless_unindexed=1 requires a contentless table" ascii
        $s10 = "pe='table'AND coalesce(rootpage,1)>0" ascii
        $s11 = "%s a subset of columns on fts5 contentless-delete table: %s" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 3169968 and 12 of them
}
