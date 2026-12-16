package com.nodle.mcd

/** The canonical E.164 rule shared by L1 and L2: `+[1-9][0-9]{0,14}` (docs/02 section 1). */
public object E164 {
    public fun isValid(e164: String): Boolean =
        e164.length in 2..16 &&
            e164[0] == '+' &&
            e164[1] in '1'..'9' &&
            e164.substring(2).all { it in '0'..'9' }
}
