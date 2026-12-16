package com.nodle.mcd.canon;

import com.google.i18n.phonenumbers.NumberParseException;
import com.google.i18n.phonenumbers.PhoneNumberUtil;
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberFormat;
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType;
import com.google.i18n.phonenumbers.Phonenumber.PhoneNumber;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Generates harness/vectors/canonicalization.json from Google libphonenumber at the pinned release.
 * The contract it implements is specified in harness/vectors/canonicalization.md. Output depends
 * only on the pinned release and {@link #SEED}: java.util.Random's algorithm is fixed by the Java
 * specification, and nothing here iterates a hash-ordered collection.
 */
public final class Generator {

  static final String LIBPHONENUMBER_VERSION = "9.0.43";
  static final long SEED = 0x4d43445f43414e4fL; // "MCD_CANO"
  static final int CORPUS_VERSION = 1;

  /** The Firebase SMS region policy allow-list, read 2026-11-25. Sorted. */
  static final List<String> SUPPORTED_REGIONS =
      List.of(
          "BG", "CA", "CC", "CN", "CO", "DE", "FK", "GB", "GE", "GL", "IO", "KR", "PR", "SH", "SM",
          "TH", "TR", "US");

  static final List<PhoneNumberType> ACCEPTED_TYPES =
      List.of(PhoneNumberType.MOBILE, PhoneNumberType.FIXED_LINE_OR_MOBILE);

  /**
   * Unsupported default regions that exercise renumbering history, shared calling codes and
   * national prefixes. Every number they canonicalize to is rejected, but the reason tells an
   * implementation whether it parsed and validated the number the same way.
   */
  static final List<String> DRIFT_REGIONS =
      List.of(
          "AR", "AU", "BJ", "BR", "CI", "GG", "IM", "IN", "IT", "JE", "JM", "KZ", "MX", "RU");

  static final int CASES_PER_SUPPORTED_REGION = 2000;
  static final int CASES_PER_DRIFT_REGION = 400;
  static final int SAMPLE_TRIES_PER_REGION = 40000;

  /** Reject reasons, in the order the contract checks them. */
  enum Reason {
    PARSE_FAILED,
    HAS_EXTENSION,
    INVALID_NUMBER,
    UNSUPPORTED_REGION,
    UNACCEPTED_TYPE;

    String code() {
      return name().toLowerCase(Locale.ROOT);
    }
  }

  static final PhoneNumberUtil UTIL = PhoneNumberUtil.getInstance();

  /** Result of the contract: exactly one of {@code e164} and {@code reason} is set. */
  record Outcome(String e164, Reason reason, String detail) {}

  static Outcome canonicalize(String raw, String defaultRegion) {
    PhoneNumber n;
    try {
      n = UTIL.parse(raw, defaultRegion);
    } catch (NumberParseException e) {
      return new Outcome(null, Reason.PARSE_FAILED, e.getErrorType().name());
    }
    if (n.hasExtension()) {
      return new Outcome(null, Reason.HAS_EXTENSION, null);
    }
    if (!UTIL.isValidNumber(n)) {
      return new Outcome(null, Reason.INVALID_NUMBER, null);
    }
    if (!SUPPORTED_REGIONS.contains(UTIL.getRegionCodeForNumber(n))) {
      return new Outcome(null, Reason.UNSUPPORTED_REGION, null);
    }
    if (!ACCEPTED_TYPES.contains(UTIL.getNumberType(n))) {
      return new Outcome(null, Reason.UNACCEPTED_TYPE, null);
    }
    return new Outcome(UTIL.format(n, PhoneNumberFormat.E164), null, null);
  }

  /**
   * Known-hard inputs, written by hand. Their expected values still come from {@link
   * #canonicalize}: the note says why the case is here, not what the answer is.
   */
  static final String[][] HARD_CASES = {
    // Mexico removed the mobile "1" after +52 and the 044/045/01 dialling prefixes in 2019-2020.
    {"+52 1 55 1234 5678", "MX", "Mexico mobile with the pre-2019 mobile 1"},
    {"+52 55 1234 5678", "MX", "Mexico mobile after 2019, no mobile 1"},
    {"+52 1 55 1234 5678", "US", "Mexico mobile 1 dialled from the US"},
    {"044 55 1234 5678", "MX", "Mexico pre-2019 local mobile prefix 044"},
    {"045 55 1234 5678", "MX", "Mexico pre-2019 long-distance mobile prefix 045"},
    {"01 55 1234 5678", "MX", "Mexico pre-2019 long-distance prefix 01"},
    // Argentina: mobiles are +54 9 <area> <number> internationally, 0<area> 15 <number> at home.
    {"+54 9 11 2345 6789", "AR", "Argentina mobile, international form with 9"},
    {"+54 11 2345 6789", "AR", "Argentina, international form without 9"},
    {"011 15 2345 6789", "AR", "Argentina mobile, national form with trunk 0 and 15"},
    {"11 15 2345 6789", "AR", "Argentina mobile, national form with 15 and no trunk 0"},
    {"+54 11 15 2345 6789", "AR", "Argentina, 15 kept in international form"},
    {"+54 9 11 2345 6789", "US", "Argentina mobile dialled from the US"},
    // Brazil added a ninth mobile digit (2012-2016) and uses carrier selection codes.
    {"+55 11 91234 5678", "BR", "Brazil mobile with the ninth digit"},
    {"+55 11 8123 4567", "BR", "Brazil mobile before the ninth digit"},
    {"0 21 11 91234 5678", "BR", "Brazil with carrier selection code 21"},
    {"011 91234 5678", "BR", "Brazil national form with trunk 0"},
    // India.
    {"+91 98765 43210", "IN", "India mobile"},
    {"098765 43210", "IN", "India mobile with trunk 0"},
    {"+91 0 98765 43210", "IN", "India mobile with trunk 0 kept after +91"},
    // Cote d'Ivoire went from 8 to 10 digits in 2021, Benin in 2024.
    {"+225 07 12 34 56 78", "CI", "Cote d'Ivoire after the 2021 10-digit renumbering"},
    {"+225 07 12 34 56", "CI", "Cote d'Ivoire before the 2021 renumbering"},
    {"+229 01 97 12 34 56", "BJ", "Benin after the 2024 10-digit renumbering"},
    {"+229 97 12 34 56", "BJ", "Benin before the 2024 renumbering"},
    // Colombia moved fixed lines to 10 digits (60x) in 2021. Mobiles kept 3xx.
    {"+57 601 234 5678", "CO", "Colombia fixed line after 2021"},
    {"+57 1 234 5678", "CO", "Colombia Bogota fixed line before 2021"},
    {"+57 300 123 4567", "CO", "Colombia mobile"},
    {"300 123 4567", "CO", "Colombia mobile, national form"},
    {"03 300 123 4567", "CO", "Colombia mobile with the old 03 prefix"},
    // NANP: +1 is shared, so the region comes from the area code.
    {"+1 787 234 5678", "US", "Puerto Rico number from the US"},
    {"787 234 5678", "US", "Puerto Rico number in US national form"},
    {"+1 876 234 5678", "US", "Jamaica, +1 but unsupported"},
    {"876 234 5678", "US", "Jamaica in US national form"},
    {"+1 416 234 5678", "US", "Canada from the US"},
    {"1 (650) 253-0000", "US", "US with trunk 1"},
    {"011 44 7400 123456", "US", "US international prefix 011"},
    {"00 44 7400 123456", "US", "00 is not the US international prefix"},
    {"+1 800 234 5678", "US", "US toll-free"},
    {"650 253 0000", "CA", "US number in Canadian national form"},
    {"1-800-FLOWERS", "US", "Vanity letters"},
    {"+1 650 CALL NOW", "US", "Vanity letters in international form"},
    // +44 covers GB plus Guernsey, Jersey and the Isle of Man as separate regions.
    {"+44 (0) 7400 123456", "GB", "UK with (0) after the country code"},
    {"07400 123456", "GB", "UK mobile, national form"},
    {"+44 07400 123456", "GB", "UK trunk 0 kept after +44"},
    {"07911 123456", "GB", "The usual sample UK mobile is a Guernsey range: region GG"},
    {"+44 7781 123456", "GB", "Guernsey mobile, +44 but region GG"},
    {"07781 123456", "GB", "Guernsey mobile in UK national form"},
    {"+44 7797 123456", "GB", "Jersey mobile, +44 but region JE"},
    {"+44 7624 123456", "GB", "Isle of Man mobile, +44 but region IM"},
    {"+44 20 7946 0018", "GB", "London fixed line"},
    {"0800 123 4567", "GB", "UK freephone"},
    // +61 covers Australia and the Cocos Islands.
    {"+61 412 345 678", "CC", "Australian mobile with the Cocos Islands as default"},
    {"0412 345 678", "CC", "Australian mobile in national form, Cocos default"},
    {"+61 8 9162 1234", "AU", "Cocos Islands fixed line"},
    // +7 covers Russia and Kazakhstan.
    {"+7 912 345 67 89", "RU", "Russia mobile"},
    {"8 912 345 67 89", "RU", "Russia mobile with trunk 8"},
    {"+7 701 234 5678", "KZ", "Kazakhstan mobile, +7 shared with Russia"},
    {"8 701 234 5678", "KZ", "Kazakhstan mobile with trunk 8"},
    // Germany: variable-length numbers.
    {"+49 1512 3456789", "DE", "Germany mobile"},
    {"01512 3456789", "DE", "Germany mobile, national form"},
    {"+49 (0)151 23456789", "DE", "Germany with (0) after the country code"},
    {"0049 151 23456789", "DE", "Germany with 00"},
    {"+49 30 1234567", "DE", "Berlin fixed line"},
    {"+49 151 234", "DE", "Germany, too short"},
    // South Korea: trunk 0 is often kept after +82, and legacy 2G prefixes 011/016-019.
    {"+82 10-1234-5678", "KR", "Korea mobile"},
    {"+82 010-1234-5678", "KR", "Korea trunk 0 kept after +82"},
    {"010-1234-5678", "KR", "Korea mobile, national form"},
    {"011-123-4567", "KR", "Korea legacy 2G prefix 011"},
    // China.
    {"+86 138 0013 8000", "CN", "China mobile"},
    {"138 0013 8000", "CN", "China mobile, national form"},
    {"0086 138 0013 8000", "CN", "China with 00"},
    {"+86 10 1234 5678", "CN", "Beijing fixed line"},
    // Turkey, Thailand, Georgia, Bulgaria.
    {"+90 532 123 45 67", "TR", "Turkey mobile"},
    {"0 (532) 123 45 67", "TR", "Turkey mobile, national form"},
    {"+66 81 234 5678", "TH", "Thailand mobile"},
    {"081 234 5678", "TH", "Thailand mobile, national form"},
    {"+66 2 123 4567", "TH", "Bangkok fixed line"},
    {"+995 555 12 34 56", "GE", "Georgia mobile"},
    {"555 12 34 56", "GE", "Georgia mobile, national form"},
    {"+359 88 123 4567", "BG", "Bulgaria mobile"},
    {"088 123 4567", "BG", "Bulgaria mobile, national form"},
    {"00359 88 123 4567", "BG", "Bulgaria with 00"},
    // Italy keeps the leading 0 in E.164, and San Marino is reachable through Italy's 0549.
    {"+39 06 1234 5678", "IT", "Italian leading zero"},
    {"+39 312 345 6789", "IT", "Italy mobile"},
    {"+378 66 12 34 56", "SM", "San Marino mobile"},
    {"+39 0549 886377", "IT", "San Marino through the Italian 0549 range"},
    {"0549 886377", "SM", "San Marino fixed line, national form"},
    {"+378 0549 886377", "SM", "San Marino fixed line, international form"},
    // Small supported territories.
    {"+299 22 12 34", "GL", "Greenland"},
    {"+500 51234", "FK", "Falkland Islands"},
    {"+290 51234", "SH", "Saint Helena"},
    {"+246 387 1234", "IO", "British Indian Ocean Territory"},
    // Unicode.
    {"\uff0b\uff11 \uff16\uff15\uff10 \uff12\uff15\uff13 \uff10\uff10\uff10\uff10", "US", "Fullwidth plus and digits"},
    {"+\u0669\u0660 \u0665\u0663\u0662 \u0661\u0662\u0663 \u0664\u0665 \u0666\u0667", "TR", "Arabic-Indic digits"},
    {"+\u06f9\u06f0 \u06f5\u06f3\u06f2 \u06f1\u06f2\u06f3 \u06f4\u06f5 \u06f6\u06f7", "TR", "Extended Arabic-Indic digits"},
    {"+1\u00a0650\u00a0253\u00a00000", "US", "No-break spaces"},
    {"+1\u2009650\u2009253\u20090000", "US", "Thin spaces"},
    {"+1\u3000650\u3000253\u30000000", "US", "Ideographic spaces"},
    {"+1\u200b650\u200b253\u200b0000", "US", "Zero-width spaces"},
    {"+1 650\u2013253\u20130000", "US", "En dashes"},
    {"\u202a+1 650 253 0000\u202c", "US", "Bidi embedding marks around the number"},
    // Extensions and URIs.
    {"+1 650 253 0000 ext. 1234", "US", "Extension, ext."},
    {"+1 650 253 0000 x1234", "US", "Extension, x"},
    {"tel:+1-650-253-0000", "US", "RFC 3966 URI"},
    {"tel:+1-650-253-0000;ext=1234", "US", "RFC 3966 URI with extension"},
    // No usable default region.
    {"+1 650 253 0000", "ZZ", "International form, unknown default region"},
    {"650 253 0000", "ZZ", "National form, unknown default region"},
    // Degenerate input.
    {"", "US", "Empty"},
    {"+", "US", "Plus only"},
    {"   ", "US", "Whitespace only"},
    {"++1 650 253 0000", "US", "Double plus"},
    {"+0 650 253 0000", "US", "Country code 0"},
    {"not a number", "US", "Letters only"},
    {"1".repeat(251), "US", "Longer than libphonenumber's 250-character input limit"},
  };

  public static void main(String[] args) throws IOException, URISyntaxException {
    if (args.length != 2) {
      throw new IllegalArgumentException("usage: Generator <spec.md> <out.json>");
    }
    checkPinnedVersion();
    checkSpec(Files.readString(Paths.get(args[0]), StandardCharsets.UTF_8));

    Random rnd = new Random(SEED);
    Corpus corpus = new Corpus();
    for (String[] c : HARD_CASES) {
      corpus.add(c[0], c[1], "hard", c[2]);
    }
    Map<String, Pool> pools = new LinkedHashMap<>();
    for (String region : SUPPORTED_REGIONS) {
      pools.put(region, sample(region, rnd));
    }
    for (String region : SUPPORTED_REGIONS) {
      generateRegion(corpus, region, pools.get(region), pools, CASES_PER_SUPPORTED_REGION, rnd);
    }
    for (String region : DRIFT_REGIONS) {
      generateRegion(corpus, region, sample(region, rnd), pools, CASES_PER_DRIFT_REGION, rnd);
    }
    Files.writeString(Paths.get(args[1]), corpus.toJson(), StandardCharsets.UTF_8);
    System.out.println("wrote " + corpus.size() + " cases to " + args[1]);
  }

  /** The classpath must hold exactly the pinned release, whatever the build file resolved. */
  static void checkPinnedVersion() throws IOException, URISyntaxException {
    Path jar =
        Paths.get(PhoneNumberUtil.class.getProtectionDomain().getCodeSource().getLocation().toURI());
    String found;
    try (JarFile f = new JarFile(jar.toFile())) {
      found = f.getManifest().getMainAttributes().getValue("Bundle-Version");
    }
    if (!LIBPHONENUMBER_VERSION.equals(found)) {
      throw new IllegalStateException(
          "libphonenumber on the classpath is " + found + ", pinned " + LIBPHONENUMBER_VERSION);
    }
  }

  /**
   * The spec's declarations must equal the generator's sets exactly: the supported-region list, the
   * accepted types, the reject-reason table and the parse error types, plus the pinned version in
   * the status line. A missing or an extra entry on either side fails.
   */
  static void checkSpec(String spec) {
    List<String> errors = new ArrayList<>();
    String status = spec.lines().filter(l -> l.startsWith("**Status:**")).findFirst().orElse("");
    if (!status.contains("`" + LIBPHONENUMBER_VERSION + "`")) {
      errors.add("status line does not name `" + LIBPHONENUMBER_VERSION + "`");
    }

    List<String> regionLists = new ArrayList<>();
    for (String para : section(spec, "### Supported regions").split("\\n\\s*\\n")) {
      if (para.strip().matches("(`[A-Z]{2}`[,\\s]*)+")) {
        regionLists.add(para);
      }
    }
    if (regionLists.size() != 1) {
      errors.add("expected one region list paragraph, found " + regionLists.size());
    } else {
      compare(errors, "supported regions", tokens(regionLists.get(0), "`([A-Z]{2})`"), SUPPORTED_REGIONS);
    }

    List<String> types = new ArrayList<>();
    for (PhoneNumberType t : ACCEPTED_TYPES) {
      types.add(t.name());
    }
    compare(errors, "accepted types", tokens(section(spec, "### Accepted types"), "`([A-Z_]+)`"), types);

    String reasonsSection = section(spec, "### Reject reasons");
    List<String> reasons = new ArrayList<>();
    for (Reason r : Reason.values()) {
      reasons.add(r.code());
    }
    compare(errors, "reject reasons", tokens(reasonsSection, "(?m)^\\| `([a-z_]+)` \\|"), reasons);
    List<String> details = new ArrayList<>();
    for (NumberParseException.ErrorType e : NumberParseException.ErrorType.values()) {
      details.add(e.name());
    }
    compare(errors, "parse error types", tokens(reasonsSection, "`([A-Z_]+)`"), details);

    if (!errors.isEmpty()) {
      throw new IllegalStateException("canonicalization.md disagrees with the generator: " + errors);
    }
  }

  /** The text under {@code heading}, up to the next heading of any level. */
  static String section(String spec, String heading) {
    int start = spec.indexOf("\n" + heading + "\n");
    if (start < 0) {
      throw new IllegalStateException("canonicalization.md has no heading: " + heading);
    }
    start += heading.length() + 2;
    Matcher next = Pattern.compile("(?m)^#").matcher(spec);
    return next.find(start) ? spec.substring(start, next.start()) : spec.substring(start);
  }

  static Set<String> tokens(String text, String regex) {
    Set<String> found = new TreeSet<>();
    Matcher m = Pattern.compile(regex).matcher(text);
    while (m.find()) {
      found.add(m.group(1));
    }
    return found;
  }

  static void compare(List<String> errors, String what, Set<String> documented, List<String> emitted) {
    Set<String> missing = new TreeSet<>(emitted);
    missing.removeAll(documented);
    Set<String> extra = new TreeSet<>(documented);
    extra.removeAll(emitted);
    if (!missing.isEmpty() || !extra.isEmpty()) {
      errors.add(what + ": not documented " + missing + ", documented but not emitted " + extra);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Sampling numbers.

  /** Valid numbers whose region is {@code region}, by type, plus near misses. */
  static final class Pool {
    final Map<PhoneNumberType, List<PhoneNumber>> byType = new EnumMap<>(PhoneNumberType.class);
    final List<PhoneNumber> accepted = new ArrayList<>();
    final List<PhoneNumber> otherTypes = new ArrayList<>();
    final List<PhoneNumber> invalid = new ArrayList<>();
    final List<PhoneNumber> sameCodeOtherRegion = new ArrayList<>();
  }

  static Pool sample(String region, Random rnd) {
    int cc = UTIL.getCountryCodeForRegion(region);
    List<String> seeds = new ArrayList<>();
    Set<PhoneNumberType> types = UTIL.getSupportedTypesForRegion(region);
    for (PhoneNumberType t : PhoneNumberType.values()) {
      if (types.contains(t)) {
        PhoneNumber ex = UTIL.getExampleNumberForType(region, t);
        if (ex != null) {
          seeds.add(UTIL.getNationalSignificantNumber(ex));
        }
      }
    }
    Pool pool = new Pool();
    if (seeds.isEmpty()) {
      return pool;
    }
    Set<String> seen = new HashSet<>();
    for (int i = 0; i < SAMPLE_TRIES_PER_REGION; i++) {
      String seed = seeds.get(rnd.nextInt(seeds.size()));
      int len = seed.length() + (rnd.nextInt(8) == 0 ? rnd.nextInt(3) - 1 : 0);
      if (len < 2) {
        continue;
      }
      int keep = rnd.nextInt(Math.min(seed.length(), len - 1) + 1);
      StringBuilder nsn = new StringBuilder(seed.substring(0, keep));
      while (nsn.length() < len) {
        nsn.append((char) ('0' + rnd.nextInt(10)));
      }
      String digits = nsn.toString();
      if (!seen.add(digits)) {
        continue;
      }
      PhoneNumber n;
      try {
        n = UTIL.parse("+" + cc + digits, "ZZ");
      } catch (NumberParseException e) {
        continue;
      }
      if (n.hasExtension() || n.getCountryCode() != cc) {
        continue;
      }
      if (!UTIL.isValidNumber(n)) {
        if (pool.invalid.size() < 400) {
          pool.invalid.add(n);
        }
        continue;
      }
      String r = UTIL.getRegionCodeForNumber(n);
      if (!region.equals(r)) {
        if (pool.sameCodeOtherRegion.size() < 200) {
          pool.sameCodeOtherRegion.add(n);
        }
        continue;
      }
      PhoneNumberType t = UTIL.getNumberType(n);
      List<PhoneNumber> bucket = pool.byType.computeIfAbsent(t, k -> new ArrayList<>());
      if (bucket.size() < 600) {
        bucket.add(n);
        (ACCEPTED_TYPES.contains(t) ? pool.accepted : pool.otherTypes).add(n);
        // Walk outward from numbers already found, so small ranges are explored too.
        if (seeds.size() < 64) {
          seeds.add(UTIL.getNationalSignificantNumber(n));
        }
      }
    }
    return pool;
  }

  static <T> T pick(List<T> list, Random rnd) {
    return list.get(rnd.nextInt(list.size()));
  }

  // ---------------------------------------------------------------------------------------------
  // Rendering a number the way people store it.

  static final String[] SEPARATORS = {"", "-", ".", "/", " - ", "  "};
  static final String[] EXTENSIONS = {" ext. ", " ext ", " x", " x ", ";ext=", " #", ",", " extn. "};
  static final String[] LABELS = {"Tel: ", "Mobile ", "tel ", "phone: ", "\u260e "};
  static final String[] SUFFIXES = {" (home)", " (mobile)", " mob", " *"};
  static final char[] UNICODE_ZEROES = {'\uff10', '\u0660', '\u06f0', '\u0966', '\u09e6', '\u0e50'};
  static final String[] UNICODE_SPACES = {"\u00a0", "\u2009", "\u202f", "\u3000", "\t", "\u200b"};
  static final String[] UNICODE_DASHES = {"\u2010", "\u2011", "\u2013", "\u2014", "\u2212", "\uff0d"};
  static final String KEYPAD = "22233344455566677778889999";

  record Rendered(String raw, String form) {}

  static Rendered render(PhoneNumber n, String region, Random rnd) {
    String cc = String.valueOf(n.getCountryCode());
    String nsn = UTIL.getNationalSignificantNumber(n);
    String intl = UTIL.format(n, PhoneNumberFormat.INTERNATIONAL);
    String national = UTIL.format(n, PhoneNumberFormat.NATIONAL);
    String raw;
    String form;
    switch (rnd.nextInt(13)) {
      case 0 -> {
        raw = UTIL.format(n, PhoneNumberFormat.E164);
        form = "e164";
      }
      case 1, 2 -> {
        raw = intl;
        form = "international";
      }
      case 3, 4 -> {
        raw = national;
        form = "national";
      }
      case 5 -> {
        raw = UTIL.format(n, PhoneNumberFormat.RFC3966);
        form = "rfc3966";
      }
      case 6 -> {
        raw = UTIL.formatOutOfCountryCallingNumber(n, region);
        form = "dialled_from_region";
      }
      case 7 -> {
        raw = "00" + intl.substring(1);
        form = "idd_00";
      }
      case 8 -> {
        raw = "+" + cc + " " + national;
        form = "plus_with_trunk";
      }
      case 9 -> {
        raw = intl.replaceFirst("^\\+" + cc + " ", "+" + cc + " (0)");
        form = "plus_paren_zero";
      }
      case 10 -> {
        raw = nsn;
        form = "nsn_digits";
      }
      case 11 -> {
        raw = cc + nsn;
        form = "cc_without_plus";
      }
      default -> {
        raw = national.replaceAll("[^0-9]", "");
        form = "national_digits";
      }
    }
    return decorate(raw, form, rnd);
  }

  static Rendered decorate(String raw, String form, Random rnd) {
    StringBuilder f = new StringBuilder(form);
    if (rnd.nextInt(4) == 0) {
      String sep = SEPARATORS[rnd.nextInt(SEPARATORS.length)];
      raw = raw.replaceAll("[ \\-]", java.util.regex.Matcher.quoteReplacement(sep));
      f.append("+separator");
    }
    if (rnd.nextInt(12) == 0) {
      raw = raw.replaceFirst("(\\d{2,4})([ \\-./]|$)", "($1)$2");
      f.append("+parens");
    }
    if (rnd.nextInt(16) == 0) {
      int cut = 1 + rnd.nextInt(3);
      raw = dropTrailingDigits(raw, cut);
      f.append("+short");
    } else if (rnd.nextInt(16) == 0) {
      StringBuilder more = new StringBuilder(raw);
      int add = 1 + rnd.nextInt(4);
      for (int i = 0; i < add; i++) {
        more.append((char) ('0' + rnd.nextInt(10)));
      }
      raw = more.toString();
      f.append("+long");
    }
    if (rnd.nextInt(25) == 0) {
      raw = raw + EXTENSIONS[rnd.nextInt(EXTENSIONS.length)] + (10 + rnd.nextInt(9990));
      f.append("+extension");
    }
    if (rnd.nextInt(30) == 0) {
      raw = vanity(raw, 2 + rnd.nextInt(4));
      f.append("+letters");
    }
    if (rnd.nextInt(30) == 0) {
      raw =
          rnd.nextBoolean()
              ? LABELS[rnd.nextInt(LABELS.length)] + raw
              : raw + SUFFIXES[rnd.nextInt(SUFFIXES.length)];
      f.append("+label");
    }
    if (rnd.nextInt(20) == 0) {
      char zero = UNICODE_ZEROES[rnd.nextInt(UNICODE_ZEROES.length)];
      StringBuilder u = new StringBuilder();
      for (char c : raw.toCharArray()) {
        u.append(c >= '0' && c <= '9' ? (char) (zero + (c - '0')) : c);
      }
      raw = u.toString();
      f.append("+unicode_digits");
    }
    if (rnd.nextInt(20) == 0) {
      raw =
          raw.replace(" ", UNICODE_SPACES[rnd.nextInt(UNICODE_SPACES.length)])
              .replace("-", UNICODE_DASHES[rnd.nextInt(UNICODE_DASHES.length)])
              .replace("+", rnd.nextBoolean() ? "+" : "\uff0b");
      f.append("+unicode_punctuation");
    }
    if (rnd.nextInt(25) == 0) {
      raw = " " + raw + (rnd.nextBoolean() ? " " : "\n");
      f.append("+padded");
    }
    return new Rendered(raw, f.toString());
  }

  static String dropTrailingDigits(String raw, int count) {
    StringBuilder b = new StringBuilder(raw);
    for (int i = b.length() - 1; i >= 0 && count > 0; i--) {
      if (Character.isDigit(b.charAt(i))) {
        b.deleteCharAt(i);
        count--;
      }
    }
    return b.toString();
  }

  /** Replaces the last {@code count} digits 2-9 with keypad letters, as in 1-800-FLOWERS. */
  static String vanity(String raw, int count) {
    char[] c = raw.toCharArray();
    for (int i = c.length - 1; i >= 0 && count > 0; i--) {
      if (c[i] >= '2' && c[i] <= '9') {
        int from = KEYPAD.indexOf(c[i]);
        c[i] = (char) ('A' + from);
        count--;
      }
    }
    return new String(c);
  }

  static String garbage(Random rnd) {
    return switch (rnd.nextInt(6)) {
      case 0 -> "";
      case 1 -> "+";
      case 2 -> String.valueOf(rnd.nextInt(1000));
      case 3 -> {
        StringBuilder b = new StringBuilder();
        int len = 3 + rnd.nextInt(10);
        for (int i = 0; i < len; i++) {
          b.append((char) ('a' + rnd.nextInt(26)));
        }
        yield b.toString();
      }
      case 4 -> {
        StringBuilder b = new StringBuilder("+");
        int len = 16 + rnd.nextInt(10);
        for (int i = 0; i < len; i++) {
          b.append((char) ('0' + rnd.nextInt(10)));
        }
        yield b.toString();
      }
      default -> "+" + (rnd.nextInt(999) + 1) + " " + rnd.nextInt(100000);
    };
  }

  /**
   * Draws numbers mostly from the region's own pool and renders each the way a contact list might
   * hold it. The rest are numbers from other supported regions, dialled from this one.
   */
  static void generateRegion(
      Corpus corpus, String region, Pool own, Map<String, Pool> supported, int target, Random rnd) {
    List<PhoneNumber> foreign = new ArrayList<>();
    for (Map.Entry<String, Pool> e : supported.entrySet()) {
      if (!e.getKey().equals(region)) {
        foreign.addAll(e.getValue().accepted);
      }
    }
    int start = corpus.size();
    int attempts = 0;
    while (corpus.size() - start < target && attempts++ < target * 20) {
      int roll = rnd.nextInt(100);
      List<PhoneNumber> from;
      if (roll < 50) {
        from = own.accepted;
      } else if (roll < 70) {
        from = own.otherTypes;
      } else if (roll < 80) {
        from = own.invalid;
      } else if (roll < 85) {
        from = own.sameCodeOtherRegion;
      } else if (roll < 98) {
        from = foreign;
      } else {
        corpus.add(garbage(rnd), region, "garbage", null);
        continue;
      }
      if (from.isEmpty()) {
        from = own.accepted.isEmpty() ? foreign : own.accepted;
      }
      Rendered r = render(pick(from, rnd), region, rnd);
      corpus.add(r.raw(), region, r.form(), null);
    }
    if (corpus.size() - start < target) {
      throw new IllegalStateException(
          region + ": only " + (corpus.size() - start) + " distinct cases of " + target);
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Output.

  static final class Corpus {
    private final List<String> lines = new ArrayList<>();
    private final Set<String> keys = new HashSet<>();

    void add(String raw, String region, String form, String note) {
      if (!keys.add(region + "\u0000" + raw)) {
        return;
      }
      Outcome o = canonicalize(raw, region);
      StringBuilder b = new StringBuilder("{\"raw\":");
      json(b, raw);
      b.append(",\"default_region\":");
      json(b, region);
      if (o.e164() != null) {
        b.append(",\"e164\":");
        json(b, o.e164());
      } else {
        b.append(",\"reject\":");
        json(b, o.reason().code());
        if (o.detail() != null) {
          b.append(",\"detail\":");
          json(b, o.detail());
        }
      }
      b.append(",\"form\":");
      json(b, form);
      if (note != null) {
        b.append(",\"note\":");
        json(b, note);
      }
      lines.add(b.append('}').toString());
    }

    int size() {
      return lines.size();
    }

    String toJson() {
      StringBuilder b = new StringBuilder("{\n");
      b.append("  \"description\": \"Phone-number canonicalization fixtures. See canonicalization.md.\",\n");
      b.append("  \"version\": ").append(CORPUS_VERSION).append(",\n");
      b.append("  \"libphonenumber_version\": \"").append(LIBPHONENUMBER_VERSION).append("\",\n");
      b.append("  \"metadata_version\": \"").append(LIBPHONENUMBER_VERSION).append("\",\n");
      b.append("  \"seed\": \"").append(String.format(Locale.ROOT, "0x%016x", SEED)).append("\",\n");
      b.append("  \"supported_regions\": ").append(stringArray(SUPPORTED_REGIONS)).append(",\n");
      List<String> types = new ArrayList<>();
      for (PhoneNumberType t : ACCEPTED_TYPES) {
        types.add(t.name());
      }
      b.append("  \"accepted_types\": ").append(stringArray(types)).append(",\n");
      List<String> reasons = new ArrayList<>();
      for (Reason r : Reason.values()) {
        reasons.add(r.code());
      }
      b.append("  \"reasons\": ").append(stringArray(reasons)).append(",\n");
      b.append("  \"cases\": [\n");
      for (int i = 0; i < lines.size(); i++) {
        b.append("    ").append(lines.get(i)).append(i + 1 < lines.size() ? ",\n" : "\n");
      }
      return b.append("  ]\n}\n").toString();
    }

    private static String stringArray(List<String> values) {
      StringBuilder b = new StringBuilder("[");
      for (int i = 0; i < values.size(); i++) {
        if (i > 0) {
          b.append(", ");
        }
        json(b, values.get(i));
      }
      return b.append(']').toString();
    }
  }

  /** JSON string with every non-printable-ASCII character escaped, so the file is plain ASCII. */
  static void json(StringBuilder b, String s) {
    b.append('"');
    for (char c : s.toCharArray()) {
      if (c == '"' || c == '\\') {
        b.append('\\').append(c);
      } else if (c >= 0x20 && c < 0x7f) {
        b.append(c);
      } else {
        b.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
      }
    }
    b.append('"');
  }

  private Generator() {}
}
