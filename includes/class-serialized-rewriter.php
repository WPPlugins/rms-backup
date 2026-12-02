<?php
namespace RMS_Backup;
if (!defined('ABSPATH')) { exit; }

/** Rewrite serialized bytes without instantiating classes or walking reference cycles. */
final class Serialized_Rewriter {
    private const MAX_BYTES = 16777216;
    private const MAX_DEPTH = 128;
    private const MAX_NODES = 100000;

    /** Unsupported, malformed or over-budget serialized values are left byte-for-byte intact. */
    public static function replace(string $value, string $from, string $to): string {
        if ($from === '' || strpos($value, $from) === false) { return $value; }
        $trimmed = trim($value);
        if (!self::candidate($trimmed)) { return str_replace($from, $to, $value); }
        $nodes = 0; $work = 0;
        try { return self::document($trimmed, $from, $to, 0, $nodes, $work); }
        catch (\UnexpectedValueException $error) { return $value; }
    }

    private static function candidate(string $value): bool {
        return $value === 'N;' || (bool) preg_match('/^[A-Za-z]:/', $value);
    }

    private static function document(string $value, string $from, string $to, int $depth, int &$nodes, int &$work): string {
        if (strlen($value) > self::MAX_BYTES - $work) { throw new \UnexpectedValueException('Serialized value exceeds byte budget.'); }
        $work += strlen($value);
        $offset = 0; $references = [];
        $result = self::token($value, $offset, $from, $to, $depth, $nodes, $work, $references, 'value');
        if ($offset !== strlen($value)) { throw new \UnexpectedValueException('Trailing serialized bytes.'); }
        return $result;
    }

    private static function expect(string $value, int &$offset, string $literal): void {
        if (substr($value, $offset, strlen($literal)) !== $literal) { throw new \UnexpectedValueException('Invalid serialized delimiter.'); }
        $offset += strlen($literal);
    }

    /** Canonical non-negative length/count; never cast an overflowing decimal. */
    private static function number(string $value, int &$offset): int {
        $end = strpos($value, ':', $offset);
        if ($end === false) { throw new \UnexpectedValueException('Missing serialized length.'); }
        $raw = substr($value, $offset, $end - $offset);
        if (!preg_match('/^(?:0|[1-9][0-9]*)$/D', $raw) || strlen($raw) > 8 || (float) $raw > self::MAX_BYTES) {
            throw new \UnexpectedValueException('Invalid serialized length.');
        }
        $offset = $end + 1;
        return (int) $raw;
    }

    private static function quoted(string $value, int &$offset, int $bytes): string {
        self::expect($value, $offset, '"');
        if ($bytes > strlen($value) - $offset) { throw new \UnexpectedValueException('Truncated serialized string.'); }
        $text = substr($value, $offset, $bytes); $offset += $bytes;
        self::expect($value, $offset, '"');
        return $text;
    }

    private static function bounded(string $value): string {
        if (strlen($value) > self::MAX_BYTES) { throw new \UnexpectedValueException('Serialized output exceeds byte budget.'); }
        return $value;
    }

    /** Append in-place rather than repeatedly copying a growing flat container. */
    private static function append(string &$output, string $fragment): void {
        if (strlen($fragment) > self::MAX_BYTES - strlen($output)) { throw new \UnexpectedValueException('Serialized output exceeds byte budget.'); }
        $output .= $fragment;
    }

    /** Check expansion before allocating a potentially enormous replacement string. */
    private static function replace_text(string $text, string $from, string $to): string {
        $growth = strlen($to) - strlen($from);
        if ($growth > 0 && substr_count($text, $from) > intdiv(self::MAX_BYTES - strlen($text), $growth)) {
            throw new \UnexpectedValueException('Serialized replacement exceeds byte budget.');
        }
        return str_replace($from, $to, $text);
    }

    /** Keys do not consume PHP reference IDs; R aliases do not, but r object aliases do. */
    private static function token(string $value, int &$offset, string $from, string $to, int $depth, int &$nodes, int &$work, array &$references, string $context): string {
        if ($depth > self::MAX_DEPTH || ++$nodes > self::MAX_NODES || $offset >= strlen($value)) {
            throw new \UnexpectedValueException('Serialized traversal budget exceeded.');
        }
        $start = $offset; $type = $value[$offset++];
        if ($context !== 'value' && $type !== 's' && $type !== 'i') { throw new \UnexpectedValueException('Invalid serialized key.'); }
        if ($type === 'R' || $type === 'r') {
            self::expect($value, $offset, ':');
            $end = strpos($value, ';', $offset);
            if ($end === false) { throw new \UnexpectedValueException('Truncated reference.'); }
            $raw = substr($value, $offset, $end - $offset);
            if (!preg_match('/^[1-9][0-9]*$/D', $raw) || strlen($raw) > 6 || !isset($references[(int) $raw])
                || ($type === 'r' && $references[(int) $raw] !== 'object')) { throw new \UnexpectedValueException('Invalid serialized reference.'); }
            if ($type === 'r') { $references[count($references) + 1] = 'object'; }
            $offset = $end + 1;
            return substr($value, $start, $offset - $start);
        }
        if ($context === 'value') { $references[count($references) + 1] = in_array($type, ['O', 'C', 'E'], true) ? 'object' : ($type === 'a' ? 'array' : 'scalar'); }
        if ($type === 'N') { self::expect($value, $offset, ';'); return 'N;'; }
        self::expect($value, $offset, ':');
        if (in_array($type, ['b', 'i', 'd'], true)) {
            $end = strpos($value, ';', $offset);
            if ($end === false) { throw new \UnexpectedValueException('Truncated scalar.'); }
            $raw = substr($value, $offset, $end - $offset);
            $valid = $type === 'b' ? ($raw === '0' || $raw === '1') : ($type === 'i'
                ? (bool) preg_match('/^-?(?:0|[1-9][0-9]*)$/D', $raw)
                : (bool) preg_match('/^(?:NAN|-?INF|-?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[Ee][+-]?[0-9]+)?)$/D', $raw));
            if (!$valid || strlen($raw) > 64) { throw new \UnexpectedValueException('Invalid serialized scalar.'); }
            $offset = $end + 1;
            return substr($value, $start, $offset - $start);
        }
        if ($type === 's' || $type === 'E') {
            $text = self::quoted($value, $offset, self::number($value, $offset));
            self::expect($value, $offset, ';');
            if ($type === 'E' || $context === 'property') { return substr($value, $start, $offset - $start); }
            if ($context === 'value' && self::candidate(trim($text))) {
                $text = self::document(trim($text), $from, $to, $depth + 1, $nodes, $work);
            } else { $text = self::replace_text($text, $from, $to); }
            self::bounded($text);
            return 's:' . strlen($text) . ':"' . $text . '";';
        }
        if ($type === 'a') {
            $count = self::number($value, $offset);
            if ($count > self::MAX_NODES) { throw new \UnexpectedValueException('Serialized array exceeds node budget.'); }
            self::expect($value, $offset, '{'); $result = 'a:' . $count . ':{';
            for ($i = 0; $i < $count; ++$i) {
                self::append($result, self::token($value, $offset, $from, $to, $depth + 1, $nodes, $work, $references, 'key'));
                self::append($result, self::token($value, $offset, $from, $to, $depth + 1, $nodes, $work, $references, 'value'));
            }
            self::expect($value, $offset, '}');
            self::append($result, '}'); return $result;
        }
        if ($type === 'O' || $type === 'C') {
            $class = self::quoted($value, $offset, self::number($value, $offset));
            if ($class === '' || strpos($class, "\0") !== false) { throw new \UnexpectedValueException('Invalid serialized class name.'); }
            self::expect($value, $offset, ':'); $count = self::number($value, $offset);
            self::expect($value, $offset, '{');
            if ($type === 'C') {
                if ($count > strlen($value) - $offset) { throw new \UnexpectedValueException('Truncated custom serialization.'); }
                $offset += $count; self::expect($value, $offset, '}');
                return substr($value, $start, $offset - $start);
            }
            if ($count > self::MAX_NODES) { throw new \UnexpectedValueException('Serialized object exceeds node budget.'); }
            $result = substr($value, $start, $offset - $start);
            for ($i = 0; $i < $count; ++$i) {
                self::append($result, self::token($value, $offset, $from, $to, $depth + 1, $nodes, $work, $references, 'property'));
                self::append($result, self::token($value, $offset, $from, $to, $depth + 1, $nodes, $work, $references, 'value'));
            }
            self::expect($value, $offset, '}');
            self::append($result, '}'); return $result;
        }
        throw new \UnexpectedValueException('Unsupported serialized token.');
    }
}
