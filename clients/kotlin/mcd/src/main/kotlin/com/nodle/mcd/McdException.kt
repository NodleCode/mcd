package com.nodle.mcd

/**
 * Every failure this library raises. Messages name what failed and never carry a number, key,
 * token, nonce, OPRF output or `idx` (AGENTS.md "Never log").
 */
public open class McdException(message: String) : Exception(message)

/** An artifact or manifest that fails parsing or verification (docs/03 section 5, reader rules). */
public class ArtifactException(message: String) : McdException(message)
