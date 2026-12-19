#include "oracle_scanner/value_codec.hpp"
#include "oracle_scanner/protocol_error.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <string>

namespace oracle_scanner {

static bool IsLeapYear(int32_t year) {
    return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
}

static uint8_t DaysInMonth(int32_t year, uint8_t month) {
    static constexpr uint8_t days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    // Oracle counts dates before 1582-10-15 in the Julian calendar, where every
    // fourth year leaps: 1500, and BC years whose number divides by 4 (4 BC,
    // not 1 BC), except 4712 BC, its first year (19c: ORA-01839 for its Feb 29).
    if (month == 2 && (year < 1582 ? year % 4 == 0 && year != -4712 : IsLeapYear(year))) {
        return 29;
    }
    return days[month - 1];
}

static void ValidateDateTime(const OracleDateTime &value) {
    // Year 0 and 1582-10-05..14 are not dates in Oracle's calendar.
    if (value.year < -4712 || value.year > 9999 || value.year == 0 || value.month < 1 || value.month > 12 ||
        value.day < 1 || value.day > DaysInMonth(value.year, value.month) ||
        (value.year == 1582 && value.month == 10 && value.day > 4 && value.day < 15) || value.hour > 23 ||
        value.minute > 59 || value.second > 59 || value.nanosecond >= 1000000000U) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "invalid Oracle date/time fields");
    }
    if (value.has_offset && (value.offset_minutes < -15 * 60 || value.offset_minutes > 15 * 60)) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle time-zone offset is outside +/-15 hours");
    }
}

std::vector<uint8_t> EncodeOracleDate(const OracleDateTime &value) {
    ValidateDateTime(value);
    auto century = value.year / 100;
    auto year_in_century = value.year - century * 100;
    return {static_cast<uint8_t>(century + 100), static_cast<uint8_t>(year_in_century + 100), value.month,
            value.day, static_cast<uint8_t>(value.hour + 1), static_cast<uint8_t>(value.minute + 1),
            static_cast<uint8_t>(value.second + 1)};
}

OracleDateTime DecodeOracleDate(const std::vector<uint8_t> &wire) {
    return DecodeOracleDateView(OracleByteView(wire));
}

OracleDateTime DecodeOracleDateView(OracleByteView wire) {
    if (wire.size() != 7) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle DATE must contain exactly 7 bytes");
    }
    OracleDateTime result;
    result.year = (static_cast<int32_t>(wire[0]) - 100) * 100 + static_cast<int32_t>(wire[1]) - 100;
    result.month = wire[2];
    result.day = wire[3];
    if (wire[4] == 0 || wire[5] == 0 || wire[6] == 0) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle DATE time fields have invalid bias");
    }
    result.hour = static_cast<uint8_t>(wire[4] - 1);
    result.minute = static_cast<uint8_t>(wire[5] - 1);
    result.second = static_cast<uint8_t>(wire[6] - 1);
    ValidateDateTime(result);
    return result;
}

std::vector<uint8_t> EncodeOracleTimestamp(const OracleDateTime &value, bool with_time_zone) {
    ValidateDateTime(value);
    if (with_time_zone && !value.has_offset) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "timestamp with time zone requires an offset");
    }
    auto result = EncodeOracleDate(value);
    result.push_back(static_cast<uint8_t>(value.nanosecond >> 24U));
    result.push_back(static_cast<uint8_t>(value.nanosecond >> 16U));
    result.push_back(static_cast<uint8_t>(value.nanosecond >> 8U));
    result.push_back(static_cast<uint8_t>(value.nanosecond));
    if (with_time_zone) {
        auto hours = value.offset_minutes / 60;
        auto minutes = value.offset_minutes - hours * 60;
        result.push_back(static_cast<uint8_t>(hours + 20));
        result.push_back(static_cast<uint8_t>(minutes + 60));
    }
    return result;
}

OracleDateTime DecodeOracleTimestamp(const std::vector<uint8_t> &wire) {
    return DecodeOracleTimestampView(OracleByteView(wire));
}

OracleDateTime DecodeOracleTimestampView(OracleByteView wire) {
    if (wire.size() != 7 && wire.size() != 11 && wire.size() != 13) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle TIMESTAMP must contain 7, 11, or 13 bytes");
    }
    auto result = DecodeOracleDateView(OracleByteView(wire.data(), 7));
    if (wire.size() >= 11) {
        result.nanosecond = (static_cast<uint32_t>(wire[7]) << 24U) | (static_cast<uint32_t>(wire[8]) << 16U) |
                            (static_cast<uint32_t>(wire[9]) << 8U) | wire[10];
    }
    if (wire.size() == 13) {
        if ((wire[11] & 0x80U) != 0) {
            throw ProtocolError(ProtocolErrorKind::UNSUPPORTED, "Oracle named time-zone regions are not supported");
        }
        auto hour = static_cast<int16_t>(wire[11] & ~uint8_t(0x40U)) - 20;
        auto minute = static_cast<int16_t>(wire[12]) - 60;
        // Each part on its own: +01:-30 and +00:90 sum to valid offsets but are not ones.
        if (minute <= -60 || minute >= 60 || (hour > 0 && minute < 0) || (hour < 0 && minute > 0)) {
            throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle time-zone offset minutes are invalid");
        }
        result.offset_minutes = static_cast<int16_t>(hour * 60 + minute);
        result.has_offset = true;
    }
    ValidateDateTime(result);
    return result;
}

static int64_t DaysFromCivil(int64_t year, int64_t month, int64_t day) {
    year -= month <= 2 ? 1 : 0;
    const int64_t era = (year >= 0 ? year : year - 399) / 400;
    const int64_t year_of_era = year - era * 400;
    const int64_t day_of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const int64_t day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    return era * 146097 + day_of_era - 719468;
}

static void CivilFromDays(int64_t days, OracleDateTime &value) {
    days += 719468;
    const int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    const int64_t day_of_era = days - era * 146097;
    const int64_t year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    const int64_t day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    const int64_t month_index = (5 * day_of_year + 2) / 153;
    const int64_t month = month_index < 10 ? month_index + 3 : month_index - 9;
    value.day = static_cast<uint8_t>(day_of_year - (153 * month_index + 2) / 5 + 1);
    value.month = static_cast<uint8_t>(month);
    value.year = static_cast<int32_t>(year_of_era + era * 400 + (month <= 2 ? 1 : 0));
}

static constexpr int64_t GREGORIAN_START_DAY = 2299161; // 1582-10-15
static constexpr int64_t UNIX_EPOCH_DAY = 2440588;      // 1970-01-01

int64_t OracleDayNumber(int32_t year, int32_t month, int32_t day) {
    if (year > 1582 || (year == 1582 && (month > 10 || (month == 10 && day >= 15)))) {
        return DaysFromCivil(year, month, day) + UNIX_EPOCH_DAY;
    }
    const int64_t a = (14 - month) / 12;
    const int64_t y = int64_t(year) + 4800 - a;
    const int64_t m = month + 12 * a - 3;
    auto day_number = day + (153 * m + 2) / 5 + 365 * y + y / 4 - 32083;
    if (year == -4712 && month <= 2) {
        day_number++; // 4712 BC, Oracle's first year, has no Feb 29
    }
    return day_number;
}

void OracleDateFromDayNumber(int64_t day_number, int32_t &year, int32_t &month, int32_t &day) {
    if (day_number >= GREGORIAN_START_DAY) {
        OracleDateTime civil;
        CivilFromDays(day_number - UNIX_EPOCH_DAY, civil);
        year = civil.year;
        month = civil.month;
        day = civil.day;
        return;
    }
    if (day_number <= 59) {
        day_number--; // 4712 BC Jan 1 .. Feb 28, a year without Feb 29
    }
    const int64_t c = day_number + 32082;
    const int64_t d = (4 * c + 3) / 1461;
    const int64_t e = c - 1461 * d / 4;
    const int64_t m = (5 * e + 2) / 153;
    day = static_cast<int32_t>(e - (153 * m + 2) / 5 + 1);
    month = static_cast<int32_t>(m + 3 - 12 * (m / 10));
    year = static_cast<int32_t>(d - 4800 + m / 10);
}

// In Oracle's calendar, so 1500-02-29 + 0 minutes stays 1500-02-29 and a shift
// across 1582-10-04/15 skips the ten days Oracle skips.
static OracleDateTime ShiftedByMinutes(const OracleDateTime &value, int64_t shift) {
    auto result = value;
    int64_t minutes = static_cast<int64_t>(value.hour) * 60 + value.minute + shift;
    int64_t days = OracleDayNumber(value.year, value.month, value.day);
    while (minutes < 0) {
        minutes += 1440;
        days--;
    }
    while (minutes >= 1440) {
        minutes -= 1440;
        days++;
    }
    result.hour = static_cast<uint8_t>(minutes / 60);
    result.minute = static_cast<uint8_t>(minutes % 60);
    if (days < 1) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle date/time shifted before 4712 BC");
    }
    int32_t year;
    int32_t month;
    int32_t day;
    OracleDateFromDayNumber(days, year, month, day);
    result.year = year;
    result.month = static_cast<uint8_t>(month);
    result.day = static_cast<uint8_t>(day);
    return result;
}

OracleDateTime OracleZonedWallClock(const OracleDateTime &utc) {
    if (!utc.has_offset) {
        return utc;
    }
    return ShiftedByMinutes(utc, utc.offset_minutes);
}

OracleDateTime OracleDatabaseZoneToUtc(const OracleDateTime &wall, int16_t zone_minutes) {
    return ShiftedByMinutes(wall, -static_cast<int64_t>(zone_minutes));
}

std::optional<int16_t> ParseOracleZoneOffset(const std::string &text) {
    // DBTIMEZONE reads `+03:00`, `-05:30` or a region name such as `Europe/Moscow`.
    if (text.size() != 6 || (text[0] != '+' && text[0] != '-') || text[3] != ':') {
        return std::nullopt;
    }
    for (const auto index : {1, 2, 4, 5}) {
        if (text[index] < '0' || text[index] > '9') {
            return std::nullopt;
        }
    }
    const int hours = (text[1] - '0') * 10 + (text[2] - '0');
    const int minutes = (text[4] - '0') * 10 + (text[5] - '0');
    if (hours > 14 || minutes > 59) {
        return std::nullopt;
    }
    const auto total = hours * 60 + minutes;
    return static_cast<int16_t>(text[0] == '-' ? -total : total);
}

template <class FLOAT, class INTEGER>
static std::vector<uint8_t> EncodeBinary(FLOAT value) {
    INTEGER bits;
    std::memcpy(&bits, &value, sizeof(bits));
    std::vector<uint8_t> result(sizeof(bits));
    for (size_t index = 0; index < sizeof(bits); index++) {
        result[index] = static_cast<uint8_t>(bits >> ((sizeof(bits) - index - 1) * 8U));
    }
    if ((result[0] & 0x80U) == 0) {
        result[0] |= 0x80U;
    } else {
        for (auto &byte : result) {
            byte = static_cast<uint8_t>(~byte);
        }
    }
    return result;
}

template <class FLOAT, class INTEGER>
static FLOAT DecodeBinary(OracleByteView wire) {
    if (wire.size() != sizeof(INTEGER)) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle binary floating-point value has wrong size");
    }
    const bool positive = (wire[0] & 0x80U) != 0;
    INTEGER bits = 0;
    for (size_t i = 0; i < wire.size(); i++) {
        const auto byte =
            positive ? (i ? wire[i] : static_cast<uint8_t>(wire[i] & 0x7fU)) : static_cast<uint8_t>(~wire[i]);
        bits = static_cast<INTEGER>((bits << 8U) | byte);
    }
    FLOAT result;
    std::memcpy(&result, &bits, sizeof(result));
    return result;
}

std::vector<uint8_t> EncodeOracleBinaryFloat(float value) {
    return EncodeBinary<float, uint32_t>(value);
}

std::vector<uint8_t> EncodeOracleBinaryDouble(double value) {
    return EncodeBinary<double, uint64_t>(value);
}

float DecodeOracleBinaryFloat(const std::vector<uint8_t> &wire) {
    return DecodeOracleBinaryFloatView(OracleByteView(wire));
}

float DecodeOracleBinaryFloatView(OracleByteView wire) {
    return DecodeBinary<float, uint32_t>(wire);
}

double DecodeOracleBinaryDouble(const std::vector<uint8_t> &wire) {
    return DecodeOracleBinaryDoubleView(OracleByteView(wire));
}

double DecodeOracleBinaryDoubleView(OracleByteView wire) {
    return DecodeBinary<double, uint64_t>(wire);
}

static int64_t ParseExponent(const std::string &text, size_t &position) {
    if (position == text.size()) {
        return 0;
    }
    if (text[position] != 'e' && text[position] != 'E') {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "invalid character in Oracle NUMBER text");
    }
    position++;
    bool negative = false;
    if (position < text.size() && (text[position] == '+' || text[position] == '-')) {
        negative = text[position++] == '-';
    }
    if (position == text.size() || !std::isdigit(static_cast<unsigned char>(text[position]))) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle NUMBER exponent has no digits");
    }
    int64_t result = 0;
    while (position < text.size() && std::isdigit(static_cast<unsigned char>(text[position]))) {
        auto digit = text[position++] - '0';
        if (result > 100000) {
            throw ProtocolError(ProtocolErrorKind::LIMIT_EXCEEDED, "Oracle NUMBER exponent is too large");
        }
        result = result * 10 + digit;
    }
    if (position != text.size()) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "invalid character after Oracle NUMBER exponent");
    }
    return negative ? -result : result;
}

static int64_t FloorDivideByTwo(int64_t value) {
    return value >= 0 ? value / 2 : -((-value + 1) / 2);
}

std::vector<uint8_t> EncodeOracleNumber(const std::string &decimal) {
    if (decimal.empty() || decimal.size() > 256) {
        throw ProtocolError(decimal.empty() ? ProtocolErrorKind::MALFORMED : ProtocolErrorKind::LIMIT_EXCEEDED,
                            "Oracle NUMBER text has an invalid size");
    }
    size_t position = 0;
    bool negative = false;
    if (decimal[position] == '+' || decimal[position] == '-') {
        negative = decimal[position++] == '-';
    }
    std::string digits;
    int64_t decimal_position = 0;
    bool saw_point = false;
    while (position < decimal.size() && decimal[position] != 'e' && decimal[position] != 'E') {
        auto character = decimal[position++];
        if (character == '.') {
            if (saw_point) {
                throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle NUMBER text has multiple decimal points");
            }
            saw_point = true;
            decimal_position = static_cast<int64_t>(digits.size());
        } else if (std::isdigit(static_cast<unsigned char>(character))) {
            digits.push_back(character);
        } else {
            throw ProtocolError(ProtocolErrorKind::MALFORMED, "invalid character in Oracle NUMBER text");
        }
    }
    if (!saw_point) {
        decimal_position = static_cast<int64_t>(digits.size());
    }
    if (digits.empty()) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle NUMBER text has no digits");
    }
    decimal_position += ParseExponent(decimal, position);

    const auto first_nonzero = digits.find_first_not_of('0');
    if (first_nonzero == std::string::npos) {
        return {0x80};
    }
    decimal_position -= static_cast<int64_t>(first_nonzero);
    digits.erase(0, first_nonzero);
    while (!digits.empty() && digits.back() == '0') {
        digits.pop_back();
    }

    const int64_t highest_power_ten = decimal_position - 1;
    const int64_t exponent_100 = FloorDivideByTwo(highest_power_ten);
    if (exponent_100 < -65 || exponent_100 > 62) {
        throw ProtocolError(ProtocolErrorKind::LIMIT_EXCEEDED, "Oracle NUMBER exponent is outside its wire range");
    }
    const size_t first_width = static_cast<size_t>(highest_power_ten - exponent_100 * 2 + 1);
    std::vector<uint8_t> groups;
    size_t digit_offset = 0;
    size_t width = first_width;
    while (digit_offset < digits.size()) {
        uint8_t group = static_cast<uint8_t>(digits[digit_offset++] - '0');
        if (width == 2) {
            group = static_cast<uint8_t>(group * 10);
            if (digit_offset < digits.size()) {
                group = static_cast<uint8_t>(group + digits[digit_offset++] - '0');
            }
        }
        groups.push_back(group);
        width = 2;
    }
    while (!groups.empty() && groups.back() == 0) {
        groups.pop_back();
    }
    if (groups.empty() || groups.size() > 20) {
        throw ProtocolError(ProtocolErrorKind::LIMIT_EXCEEDED, "Oracle NUMBER exceeds 40 decimal digits");
    }

    std::vector<uint8_t> result;
    result.reserve(groups.size() + 2);
    result.push_back(static_cast<uint8_t>(negative ? 62 - exponent_100 : exponent_100 + 193));
    for (auto group : groups) {
        result.push_back(static_cast<uint8_t>(negative ? 101 - group : group + 1));
    }
    if (negative && result.size() < 21) {
        result.push_back(102);
    }
    return result;
}

std::string DecodeOracleNumber(const std::vector<uint8_t> &wire) {
    return DecodeOracleNumberView(OracleByteView(wire));
}

std::string DecodeOracleNumberView(OracleByteView wire) {
    if (wire.empty() || wire.size() > 21) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle NUMBER wire value has an invalid size");
    }
    if (wire.size() == 1 && wire[0] == 0x80) {
        return "0";
    }
    const bool negative = wire[0] < 0x80;
    const int64_t exponent_100 = negative ? 62 - wire[0] : static_cast<int64_t>(wire[0]) - 193;
    if (exponent_100 < -65 || exponent_100 > 62 || wire.size() == 1) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle NUMBER exponent or mantissa is invalid");
    }
    size_t end = wire.size();
    if (negative && wire.back() == 102) {
        end--;
    }
    if (end == 1) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle NUMBER mantissa is empty");
    }
    std::vector<uint8_t> groups;
    for (size_t index = 1; index < end; index++) {
        const int value = negative ? 101 - wire[index] : wire[index] - 1;
        if (value < 0 || value > 99 || (index + 1 == end && value == 0)) {
            throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle NUMBER contains an invalid base-100 digit");
        }
        groups.push_back(static_cast<uint8_t>(value));
    }
    if (groups[0] == 0) {
        // Oracle writes no leading zero digit; one would print as "005".
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle NUMBER has a leading zero base-100 digit");
    }

    std::string digits = std::to_string(groups[0]);
    for (size_t index = 1; index < groups.size(); index++) {
        digits.push_back(static_cast<char>('0' + groups[index] / 10));
        digits.push_back(static_cast<char>('0' + groups[index] % 10));
    }
    const int64_t decimal_position = static_cast<int64_t>(std::to_string(groups[0]).size()) + exponent_100 * 2;
    std::string result;
    if (decimal_position <= 0) {
        result = "0." + std::string(static_cast<size_t>(-decimal_position), '0') + digits;
    } else if (decimal_position >= static_cast<int64_t>(digits.size())) {
        result = digits + std::string(static_cast<size_t>(decimal_position - digits.size()), '0');
    } else {
        result = digits.substr(0, static_cast<size_t>(decimal_position)) + "." +
                 digits.substr(static_cast<size_t>(decimal_position));
    }
    if (result.find('.') != std::string::npos) {
        while (result.back() == '0') {
            result.pop_back();
        }
        if (result.back() == '.') {
            result.pop_back();
        }
    }
    return negative ? "-" + result : result;
}

std::optional<int64_t> TryDecodeOracleInteger(const std::vector<uint8_t> &wire) {
    return TryDecodeOracleIntegerView(OracleByteView(wire));
}

std::optional<int64_t> TryDecodeOracleIntegerView(OracleByteView wire) {
    // The checks are DecodeOracleNumber's, answered with "no" rather than
    // an error so that the error stays where it was.
    if (wire.empty() || wire.size() > 21) {
        return std::nullopt;
    }
    if (wire.size() == 1 && wire[0] == 0x80) {
        return 0;
    }
    const bool negative = wire[0] < 0x80;
    const int64_t exponent_100 = negative ? 62 - wire[0] : static_cast<int64_t>(wire[0]) - 193;
    if (exponent_100 < -65 || exponent_100 > 62 || wire.size() == 1) {
        return std::nullopt;
    }
    size_t end = wire.size();
    if (negative && wire.back() == 102) {
        end--;
    }
    if (end == 1) {
        return std::nullopt;
    }
    // The first base-100 digit is worth 100^exponent_100 and the last one is
    // never zero, so the value is whole exactly when the last digit is not
    // below the units place.
    const auto digit_count = static_cast<int64_t>(end - 1);
    if (exponent_100 < digit_count - 1) {
        return std::nullopt;
    }
    constexpr uint64_t limit = uint64_t {1} << 63U;
    uint64_t magnitude = 0;
    for (size_t index = 1; index < end; index++) {
        const int value = negative ? 101 - wire[index] : wire[index] - 1;
        if (value < 0 || value > 99 || (index + 1 == end && value == 0)) {
            return std::nullopt;
        }
        if (magnitude > (limit - static_cast<uint64_t>(value)) / 100U) {
            return std::nullopt;
        }
        magnitude = magnitude * 100U + static_cast<uint64_t>(value);
    }
    for (int64_t scale = digit_count - 1; scale < exponent_100; scale++) {
        if (magnitude > limit / 100U) {
            return std::nullopt;
        }
        magnitude *= 100U;
    }
    if (negative) {
        return magnitude == limit ? (std::numeric_limits<int64_t>::min)() : -static_cast<int64_t>(magnitude);
    }
    if (magnitude == limit) {
        return std::nullopt;
    }
    return static_cast<int64_t>(magnitude);
}

// Two portable 64-bit limbs: no compiler-specific 128-bit integer dependency.
static constexpr bool ScaledMultiplyAdd(OracleScaledInteger &value, uint32_t factor, uint32_t digit) {
    const auto low = (value.lower & 0xffffffffU) * factor + digit;
    const auto high = (value.lower >> 32U) * factor + (low >> 32U);
    const auto carry = high >> 32U;
    if (value.upper > ((std::numeric_limits<uint64_t>::max)() - carry) / factor) {
        return false;
    }
    value.lower = (high << 32U) | (low & 0xffffffffU);
    value.upper = value.upper * factor + carry;
    return true;
}

static constexpr std::array<OracleScaledInteger, 39> DecimalLimits() {
    std::array<OracleScaledInteger, 39> result {};
    result[0].lower = 1;
    for (size_t i = 1; i < result.size(); i++) {
        result[i] = result[i - 1];
        ScaledMultiplyAdd(result[i], 10, 0);
    }
    return result;
}

std::optional<OracleScaledInteger> TryDecodeOracleScaledInteger(OracleByteView wire, uint8_t precision, uint8_t scale) {
    if (!precision || precision > 38 || scale > precision || wire.empty() || wire.size() > 21) {
        return std::nullopt;
    }
    OracleScaledInteger result;
    if (wire.size() == 1 && wire[0] == 0x80) {
        return result;
    }
    result.negative = wire[0] < 0x80;
    const int64_t exponent = result.negative ? 62 - wire[0] : static_cast<int64_t>(wire[0]) - 193;
    if (exponent < -65 || exponent > 62 || wire.size() == 1) {
        return std::nullopt;
    }
    size_t end = wire.size();
    if (result.negative && wire.back() == 102) {
        end--;
    }
    if (end == 1) {
        return std::nullopt;
    }
    const auto digits = static_cast<int64_t>(end - 1);
    const int64_t shift = 2 * (exponent - digits + 1) + scale;
    const int tail = result.negative ? 101 - wire[end - 1] : wire[end - 1] - 1;
    // A canonical final base-100 digit is nonzero, so it has at most one
    // removable decimal zero. Anything requiring rounding takes the old path.
    if (shift < -1 || shift > 38 || (shift == -1 && tail % 10 != 0)) {
        return std::nullopt;
    }
    for (size_t i = 1; i < end; i++) {
        const int digit = result.negative ? 101 - wire[i] : wire[i] - 1;
        if (digit < 0 || digit > 99 || (i + 1 == end && digit == 0)) {
            return std::nullopt;
        }
        const bool divide_last = shift == -1 && i + 1 == end;
        if (!ScaledMultiplyAdd(result, divide_last ? 10 : 100, divide_last ? digit / 10 : digit)) {
            return std::nullopt;
        }
    }
    for (int64_t i = 0; i < shift; i++) {
        if (!ScaledMultiplyAdd(result, 10, 0)) {
            return std::nullopt;
        }
    }
    static constexpr auto limits = DecimalLimits();
    const auto &limit = limits[precision];
    if (result.upper > limit.upper || (result.upper == limit.upper && result.lower >= limit.lower)) {
        return std::nullopt;
    }
    return result;
}

constexpr uint32_t INTERVAL_SIGN_OFFSET = 0x80000000U;
constexpr int INTERVAL_FIELD_OFFSET = 60;

static void PutBigEndian(std::vector<uint8_t> &out, uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

static uint32_t GetBigEndian(const uint8_t *data) {
    return (static_cast<uint32_t>(data[0]) << 24U) | (static_cast<uint32_t>(data[1]) << 16U) |
           (static_cast<uint32_t>(data[2]) << 8U) | data[3];
}

static int32_t ReadOffsetInteger(const uint8_t *data) {
    return static_cast<int32_t>(static_cast<int64_t>(GetBigEndian(data)) - static_cast<int64_t>(INTERVAL_SIGN_OFFSET));
}

static int ReadIntervalField(uint8_t byte, int limit, const char *what) {
    const auto value = static_cast<int>(byte) - INTERVAL_FIELD_OFFSET;
    if (value < -limit || value > limit) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, std::string("Oracle INTERVAL ") + what + " is out of range");
    }
    return value;
}

// Oracle carries an interval's sign on every component, so the non-zero ones agree:
// -5-11 is year -5 and month -11. Components that disagree are not a value Oracle
// writes, and summed they would read as a different interval, so they are refused.
static void RequireOneSign(std::initializer_list<int64_t> components, const char *what) {
    bool positive = false;
    bool negative = false;
    for (const auto component : components) {
        positive = positive || component > 0;
        negative = negative || component < 0;
    }
    if (positive && negative) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED,
                            std::string("Oracle ") + what + " components have different signs");
    }
}

// An encoder argument outside the field's range would be cut to a byte and
// written as a different value.
static void RequireIntervalField(int64_t value, int64_t limit, const char *what) {
    if (value < -limit || value > limit) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, std::string("Oracle INTERVAL ") + what + " is out of range");
    }
}

std::vector<uint8_t> EncodeOracleIntervalYearMonth(int32_t years, int32_t months) {
    RequireIntervalField(months, 11, "month");
    RequireOneSign({years, months}, "INTERVAL YEAR TO MONTH");
    std::vector<uint8_t> wire;
    PutBigEndian(wire, static_cast<uint32_t>(static_cast<int64_t>(years) + INTERVAL_SIGN_OFFSET));
    wire.push_back(static_cast<uint8_t>(months + INTERVAL_FIELD_OFFSET));
    return wire;
}

OracleIntervalYearMonth DecodeOracleIntervalYearMonth(const std::vector<uint8_t> &wire) {
    return DecodeOracleIntervalYearMonth(OracleByteView(wire));
}

OracleIntervalYearMonth DecodeOracleIntervalYearMonth(OracleByteView wire) {
    if (wire.size() != 5) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle INTERVAL YEAR TO MONTH must be 5 bytes");
    }
    OracleIntervalYearMonth result;
    const auto years = ReadOffsetInteger(wire.data());
    const auto months = ReadIntervalField(wire[4], 11, "month");
    RequireOneSign({years, months}, "INTERVAL YEAR TO MONTH");
    result.months = static_cast<int64_t>(years) * 12 + months;
    return result;
}

std::vector<uint8_t> EncodeOracleIntervalDaySecond(int32_t days, int32_t hours, int32_t minutes, int32_t seconds,
                                                   int32_t nanoseconds) {
    RequireIntervalField(hours, 23, "hour");
    RequireIntervalField(minutes, 59, "minute");
    RequireIntervalField(seconds, 59, "second");
    RequireIntervalField(nanoseconds, 999999999, "fractional second");
    RequireOneSign({days, hours, minutes, seconds, nanoseconds}, "INTERVAL DAY TO SECOND");
    std::vector<uint8_t> wire;
    PutBigEndian(wire, static_cast<uint32_t>(static_cast<int64_t>(days) + INTERVAL_SIGN_OFFSET));
    wire.push_back(static_cast<uint8_t>(hours + INTERVAL_FIELD_OFFSET));
    wire.push_back(static_cast<uint8_t>(minutes + INTERVAL_FIELD_OFFSET));
    wire.push_back(static_cast<uint8_t>(seconds + INTERVAL_FIELD_OFFSET));
    PutBigEndian(wire, static_cast<uint32_t>(static_cast<int64_t>(nanoseconds) + INTERVAL_SIGN_OFFSET));
    return wire;
}

OracleIntervalDaySecond DecodeOracleIntervalDaySecond(const std::vector<uint8_t> &wire) {
    return DecodeOracleIntervalDaySecond(OracleByteView(wire));
}

OracleIntervalDaySecond DecodeOracleIntervalDaySecond(OracleByteView wire) {
    if (wire.size() != 11) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle INTERVAL DAY TO SECOND must be 11 bytes");
    }
    OracleIntervalDaySecond result;
    result.days = ReadOffsetInteger(wire.data());
    const auto hours = ReadIntervalField(wire[4], 23, "hour");
    const auto minutes = ReadIntervalField(wire[5], 59, "minute");
    const auto seconds = ReadIntervalField(wire[6], 59, "second");
    const auto nanoseconds = ReadOffsetInteger(wire.data() + 7);
    if (nanoseconds <= -1000000000 || nanoseconds >= 1000000000) {
        throw ProtocolError(ProtocolErrorKind::MALFORMED, "Oracle INTERVAL fractional seconds are out of range");
    }
    RequireOneSign({result.days, hours, minutes, seconds, nanoseconds}, "INTERVAL DAY TO SECOND");
    result.nanoseconds =
        ((static_cast<int64_t>(hours) * 60 + minutes) * 60 + seconds) * 1000000000LL + nanoseconds;
    return result;
}

std::optional<std::string> TryDecodeOracleRowid(const std::vector<uint8_t> &wire) {
    return TryDecodeOracleRowid(OracleByteView(wire));
}

std::optional<std::string> TryDecodeOracleRowid(OracleByteView wire) {
    size_t offset = 0;
    if (wire.size() == 13 && wire[0] == 1) {
        offset = 1;
    } else if (wire.size() != 12) {
        return std::nullopt;
    }
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const auto *data = wire.data() + offset;
    std::string text;
    const auto put = [&](uint64_t value, int digits) {
        for (int shift = (digits - 1) * 6; shift >= 0; shift -= 6) {
            text.push_back(alphabet[(value >> shift) & 63U]);
        }
    };
    put(GetBigEndian(data), 6);
    put((static_cast<uint32_t>(data[4]) << 8U) | data[5], 3);
    put(GetBigEndian(data + 6), 6);
    put((static_cast<uint32_t>(data[10]) << 8U) | data[11], 3);
    return text;
}

} // namespace oracle_scanner
