rule Sightlines_tlsh_fffcd86c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fffcd86c"
        date = "2026-12-08"
        campaign = "tlsh-fffcd86c"
        family = ""
        hash = "1d89c9edfb5e82ad0a7837f62379984d516242eb97353cac0fa5492bc64e60cd"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fffcd86c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " socket($sock, AF_INET, SOCK_STREAM, 0) or return (undef, undef, \"socket failed: $!\");" ascii
        $s1 = "sub my_setsid { return syscall($SETSID_NR) >= 0; }" ascii
        $s2 = " open $system_journal, '|-', $logger, '-t', '[kworker/2:51S]' or die \"Cannot open system journal: $!" ascii
        $s3 = " sysopen($fh, $out_path, 2 | 64 | 128, 0600) or die \"Cannot create temp file: $!\\n\";" ascii
        $s4 = " open STDOUT, '>&', $system_journal or die \"Cannot redirect stdout: $!\\n\";" ascii
        $s5 = "     print STDERR \"[CMD] action=$action text=$cmd->{text} reply=$reply\\n\";" ascii
        $s6 = "  print {$process_name} \"[kworker/2:51S]\\n\";" ascii
        $s7 = " open STDERR, '>&', $system_journal or die \"Cannot redirect stderr: $!\\n\";" ascii
        $s8 = " fcntl($sock, F_SETFL, $flags | O_NONBLOCK);" ascii
        $s9 = " die \"Invalid command\\n\" if !length($command) || length($command) > 350 || $command =~ /[\\r\\n\\0]/;" ascii
        $s10 = "       send_irc(\"PRIVMSG $reply :Bot $nick; membri: \" . scalar(keys %members));" ascii
        $s11 = "  else { send_irc(\"PART $target :Control\"); %members = () if lc($target) eq lc($channel); }" ascii
    condition:
        filesize < 1048576 and 12 of them
}
