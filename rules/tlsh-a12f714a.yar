rule Sightlines_tlsh_a12f714a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-a12f714a"
        date = "2026-12-04"
        campaign = "tlsh-a12f714a"
        family = ""
        hash = "65b6559e00e3acaf44374a1ac44bb56ab556e6d7e469817cdd9624636c8d3b55"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-a12f714a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "+*.-:9;9?>A@CBDBFEHGJILKNMPORQTSXWYWZW^]_]`]bahgkjljmjnjpotsusvsws|{" wide
        $s1 = "KSystem.Net.Mail.SmtpClient+<<SendMailAsync>g__WaitAndRethrowIfNeeded|75_0>d" ascii
        $s2 = "2System.Net.Mail.SmtpConnection+<FlushAsync>d__32`1" ascii
        $s3 = "7System.Net.Mime.QuotedPrintableStream+<FlushAsync>d__28" ascii
        $s4 = "?System.Net.Mail.MailCommand+<<SendAsync>g__SendAndCheck|0_0>d`1" ascii
        $s5 = "4System.Net.Mail.SmtpTransport+<SendMailAsync>d__25`1" ascii
        $s6 = "?System.Net.Mime.QuotedPrintableStream+<FlushInternalAsync>d__29" ascii
        $s7 = "8System.Net.Mime.QEncodedStream+<FlushInternalAsync>d__22" ascii
        $s8 = "=System.Net.Mail.SmtpReplyReaderFactory+<ReadLineAsync>d__17`1" ascii
        $s9 = "0System.Net.Mime.QEncodedStream+<FlushAsync>d__20" ascii
        $s10 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s11 = "-System.Net.Mail.AuthCommand+<SendAsync>d__0`1" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
