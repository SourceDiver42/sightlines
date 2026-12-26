rule Sightlines_tlsh_2b75908a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2b75908a"
        date = "2026-12-20"
        campaign = "tlsh-2b75908a"
        family = ""
        hash = "5118c9241a7bb225bf4fbeb245aeb535c3fbe8f3b7a26e9e19cb728f9672e259"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2b75908a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  socket(SOCK2, PF_INET, SOCK_DGRAM, 17) or $cp++;" ascii
        $s1 = "  $request .= \"Pragma: no-cache\\015\\012\" if ($main::http_no_cache);" ascii
        $s2 = "   my $IRC_socket = IO::Socket::INET->new(Proto=>\"tcp\", PeerAddr=>\"$servidor_con\", PeerPort=>$porta_" ascii
        $s3 = "    $sendsock = IO::Socket::INET->new(Listen=>1, LocalPort =>$porta, Proto => 'tcp') and $dcc_sel->a" ascii
        $s4 = "  socket(SOCK3, PF_INET, SOCK_RAW, 1) or $cp++;" ascii
        $s5 = "  socket(SOCK4, PF_INET, SOCK_RAW, 6) or $cp++;" ascii
        $s6 = "  socket(SOCK1, PF_INET, SOCK_RAW, 2) or $cp++;" ascii
        $s7 = "     sendraw(\"USER $ircname \".$IRC_socket->sockhost.\" $servidor_con :$realname\");" ascii
        $s8 = "  my $dccsock = IO::Socket::INET->new(Proto=>\"tcp\", PeerAddr=>$dccip, PeerPort=>$dccporta, Timeout=>" ascii
        $s9 = "  &::ctcp(\"$nick\", \"DCC SEND $dccark $longip $porta $size_total\");" ascii
        $s10 = "    # print \"CODE=$main::http_get_result\\n$b1\\n\";" ascii
        $s11 = "  my $request = \"GET $path HTTP/1.0\\015\\012\"" ascii
    condition:
        filesize < 1048576 and 12 of them
}
