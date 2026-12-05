rule Sightlines_mutex_9e56c633_cartastrap
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign mutex-9e56c633"
        date = "2026-12-04"
        campaign = "mutex-9e56c633"
        family = "cartastrap"
        hash = "6a2dd0d449860802c3b67c9ad4b409d193e336cb3311568f68897e549b20c2f4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/mutex-9e56c633.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "INSERT INTO %s.sqlite_schema SELECT*FROM \"%w\".sqlite_schema WHERE type IN('view','trigger') OR(type=" ascii
        $s1 = "SELECT'INSERT INTO %s.'||quote(name)||' SELECT*FROM\"%w\".'||quote(name)FROM %s.sqlite_schema WHERE ty" ascii
        $s2 = "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Security Center\" /v UILockdown /t REG_DWO" ascii
        $s3 = "UPDATE \"%w\".sqlite_master SET sql = sqlite_add_constraint(sql, %.*Q, -1) WHERE type='table' AND tbl_" ascii
        $s4 = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings\" /v NOC_GLOBAL_SETTIN" ascii
        $s5 = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Notifications\" /v ToastEnabled /t REG_DWORD " ascii
        $s6 = "SELECT sqlite_fail('constraint failed', %d) FROM %Q.%Q AS x WHERE x.%.*s IS NULL" ascii
        $s7 = "SELECT sqlite_fail('constraint %q already exists', %d) FROM \"%w\".sqlite_master WHERE type='table' AN" ascii
        $s8 = "SELECT name, encrypted_value FROM cookies WHERE host_key LIKE '%roblox%'" ascii
        $s9 = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\" /v ShowSyncProviderNotifi" ascii
        $s10 = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Security Center\\Monitoring\" /v DisableNotifications /t REG_DWORD /d" ascii
        $s11 = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\" /v EnableBalloonTips /t R" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6206464 and 12 of them
}
