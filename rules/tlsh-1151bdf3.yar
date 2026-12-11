rule Sightlines_tlsh_1151bdf3_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1151bdf3"
        date = "2026-11-29"
        campaign = "tlsh-1151bdf3"
        family = ""
        hash = "04d256906da0c236e077588d4ad0947ea08cb8da8e2cf5f9d2bae87ec9a585f4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1151bdf3.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Mandroidx.view.accessibility.AccessibilityNodeInfoCompat.STATE_DESCRIPTION_KEY" ascii
        $s1 = "Landroidx.view.accessibility.AccessibilityNodeInfoCompat.BOOLEAN_PROPERTY_KEY" ascii
        $s2 = "Landroidx.view.accessibility.AccessibilityNodeInfoCompat.BOUNDS_IN_WINDOW_KEY" ascii
        $s3 = "Handroidx.view.accessibility.AccessibilityNodeInfoCompat.TOOLTIP_TEXT_KEY" ascii
        $s4 = "Kandroidx.view.accessibility.AccessibilityNodeInfoCompat.SPANS_ACTION_ID_KEY" ascii
        $s5 = "Handroidx.core.view.inputmethod.EditorInfoCompat.CONTENT_SURROUNDING_TEXT" ascii
        $s6 = "Kandroidx.view.accessibility.AccessibilityNodeInfoCompat.CONTAINER_TITLE_KEY" ascii
        $s7 = "Gandroidx.view.accessibility.AccessibilityNodeInfoCompat.SPANS_FLAGS_KEY" ascii
        $s8 = "Gandroidx.view.accessibility.AccessibilityNodeInfoCompat.SPANS_START_KEY" ascii
        $s9 = "AInvalid hash algorithm, only SHA2-256 over 4 KB chunks supported." ascii
        $s10 = "Fandroidx.view.accessibility.AccessibilityNodeInfoCompat.PANE_TITLE_KEY" ascii
        $s11 = "Fandroidx.core.view.inputmethod.EditorInfoCompat.CONTENT_SELECTION_HEAD" ascii
    condition:
        filesize < 17868194 and 12 of them
}
