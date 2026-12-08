package com.techsophy.tsf.account.bulk;

import com.fasterxml.jackson.databind.MappingIterator;
import com.fasterxml.jackson.dataformat.csv.CsvMapper;
import com.fasterxml.jackson.dataformat.csv.CsvParser;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Strict CSV reader: problems with the file reject the upload, problems with a row fail only that row. */
@Component
public class BulkCsvParser {

    static final int MAX_ROWS = 5000;
    static final int MAX_BYTES = 5 * 1024 * 1024;
    static final Set<String> COLUMNS = Set.of("userName", "emailId", "firstName", "lastName", "department",
            "mobileNumber", "roles", "groups", "identitySource", "idpAlias");
    private static final Pattern FILE_NAME = Pattern.compile("^[A-Za-z0-9 _()-]{1,100}\\.[cC][sS][vV]$");
    /** International numbers start with + ; digits and separators only, so they cannot be a formula call. */
    private static final Pattern PHONE = Pattern.compile("^\\+[0-9][0-9 ().-]{3,30}$");
    private static final CsvMapper CSV = CsvMapper.builder()
            .enable(CsvParser.Feature.WRAP_AS_ARRAY)
            .enable(CsvParser.Feature.SKIP_EMPTY_LINES)
            .build();

    /** One data row; {@code error} is null when the cells are safe to validate further. */
    public record Row(int rowNumber, Map<String, String> values, String error) {
    }

    public List<Row> parse(String fileName, byte[] content) {
        if (content.length > MAX_BYTES) {
            throw new ApiException(ApiErrorCode.PAYLOAD_TOO_LARGE, "The file is larger than 5 MB.");
        }
        if (fileName == null || !FILE_NAME.matcher(fileName).matches()
                || fileName.substring(0, fileName.length() - 4).isBlank()) {
            throw invalid("File name must be a plain .csv name (letters, digits, space, _ - ( ) only).");
        }
        String text = decode(content);
        try (MappingIterator<String[]> lines = CSV.readerFor(String[].class).readValues(text)) {
            if (!lines.hasNextValue()) {
                throw invalid("The file is empty.");
            }
            List<String> header = header(lines.nextValue());
            List<Row> rows = new ArrayList<>();
            while (lines.hasNextValue()) {
                String[] cells = lines.nextValue();
                if (rows.size() == MAX_ROWS) {
                    throw invalid("The file has more than " + MAX_ROWS + " rows.");
                }
                rows.add(row(rows.size() + 1, header, cells));
            }
            if (rows.isEmpty()) {
                throw invalid("The file has a header but no rows.");
            }
            return rows;
        } catch (IOException ex) {
            throw invalid("The file is not valid CSV.");
        }
    }

    private static String decode(byte[] content) {
        try {
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(content)).toString();
            if (text.indexOf('\0') >= 0) {
                throw invalid("The file is not a text file.");
            }
            return text.startsWith("\uFEFF") ? text.substring(1) : text;
        } catch (CharacterCodingException ex) {
            throw invalid("The file must be UTF-8 encoded.");
        }
    }

    private static List<String> header(String[] cells) {
        List<String> header = new ArrayList<>();
        for (String cell : cells) {
            String name = cell.trim();
            if (!COLUMNS.contains(name) || header.contains(name)) {
                throw invalid("Unknown or repeated column. Allowed columns: userName, emailId, firstName, "
                        + "lastName, department, mobileNumber, roles, groups, identitySource, idpAlias.");
            }
            header.add(name);
        }
        if (!header.contains("userName") || !header.contains("emailId")) {
            throw invalid("Columns userName and emailId are required.");
        }
        return header;
    }

    private static Row row(int number, List<String> header, String[] cells) {
        Map<String, String> values = new LinkedHashMap<>();
        String error = cells.length == header.size() ? null : "Row does not have " + header.size() + " columns.";
        for (int i = 0; i < Math.min(cells.length, header.size()); i++) {
            String raw = cells[i];
            String value = raw.trim();
            // Spreadsheet formula injection: neutralize before the value is ever stored or echoed back
            boolean phone = "mobileNumber".equals(header.get(i)) && PHONE.matcher(raw).matches();
            if (!phone && (!raw.isEmpty() && "=+-@\t\r".indexOf(raw.charAt(0)) >= 0
                    || !value.isEmpty() && "=+-@".indexOf(value.charAt(0)) >= 0)) {
                error = header.get(i) + " must not start with = + - or @.";
                value = "'" + value.replaceAll("\\p{Cntrl}", "");
            } else if (value.chars().anyMatch(Character::isISOControl)) {
                error = header.get(i) + " contains control characters.";
                value = "";
            }
            if (!value.isEmpty()) {
                values.put(header.get(i), value);
            }
        }
        return new Row(number, values, error);
    }

    private static ApiException invalid(String message) {
        return new ApiException(ApiErrorCode.INVALID_CSV_UPLOAD, message);
    }
}
