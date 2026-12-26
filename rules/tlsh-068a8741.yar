rule Sightlines_tlsh_068a8741_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-068a8741"
        date = "2026-12-24"
        campaign = "tlsh-068a8741"
        family = ""
        hash = "0428bd1ce1761beea3ac58bfa32bbed236d04810ad38d455e03fd5aa08fe4747"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-068a8741.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1.0\">" ascii
        $s1 = "    <svg class=\"spinner\" width=\"90px\" height=\"90px\" viewBox=\"0 0 47 47\"" ascii
        $s2 = "        -webkit-transform: rotate(360deg);" ascii
        $s3 = "    font-family: \"Montserrat\", sans-serif;" ascii
        $s4 = "        -webkit-transform: rotate(0deg);" ascii
        $s5 = "        -moz-transform: rotate(360deg);" ascii
        $s6 = "                    <path d=\"M13.7718598,8.94461585 C16.1424939,7.68077439 18.4500793,6.28968902 20." ascii
        $s7 = "    -webkit-animation: spin 1s ease-out;" ascii
        $s8 = "                    <path d=\"M4.97133902,25.64555 C9.93385122,27.1873793 14.7737049,29.036428 19.674" ascii
        $s9 = "                    <path d=\"M28.9972232,29.3489207 C29.5789915,27.69475 30.0684793,26.0113476 30.74" ascii
        $s10 = "                    <path d=\"M22.6150244,4.52988293 C23.1538049,3.06256585 23.6031707,1.59582195 24." ascii
        $s11 = "                    <path d=\"M29.1793195,18.0496049 C33.5600634,19.4670561 37.9081366,21.0776659 42." ascii
    condition:
        filesize < 1048576 and 12 of them
}
