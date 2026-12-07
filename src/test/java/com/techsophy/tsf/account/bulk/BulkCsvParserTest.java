package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.error.ApiException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BulkCsvParserTest {

    private static final String HEADER = "userName,emailId\n";
    private final BulkCsvParser parser = new BulkCsvParser();

    @Test
    void rejectsUnsafeFiles() {
        for (String name : new String[]{null, "../a.csv", "a.exe.csv", "a.txt"}) {
            rejected(name, HEADER + "a,b\n");
        }
        rejected("a.csv", "");
        rejected("a.csv", HEADER);
        rejected("a.csv", "userName\na\n");
        rejected("a.csv", "userName,emailId,password\na,b,c\n");
        rejected("a.csv", "userName,userName,emailId\na,b,c\n");
        rejected("a.csv", HEADER + "a\0,b\n");
        rejected("a.csv", HEADER + "\"unclosed,b\n");
        rejected("a.csv", HEADER + "a,b\n".repeat(BulkCsvParser.MAX_ROWS + 1));
        assertThatThrownBy(() -> parser.parse("a.csv", new byte[]{(byte) 0xC3, 0x28}))
                .isInstanceOf(ApiException.class);
    }

    @Test
    void failsOnlyTheBadRowAndNeutralizesFormulas() {
        List<BulkCsvParser.Row> rows = parse("﻿" + HEADER
                + "good,g@x.io\n"
                + "=HYPERLINK(1),a@x.io\n"
                + "\" +1\",b@x.io\n"
                + "short\n"
                + "\"li\nne\",c@x.io\n");

        assertThat(rows.get(0).error()).isNull();
        assertThat(rows.get(1).values().get("userName")).startsWith("'=");
        assertThat(rows.get(2).values().get("userName")).isEqualTo("'+1");
        assertThat(rows.subList(1, 5)).allSatisfy(r -> assertThat(r.error()).isNotNull());
    }

    @Test
    void allowsPhoneNumbersStartingWithPlusOnlyInTheMobileColumn() {
        List<BulkCsvParser.Row> rows = parse("userName,emailId,mobileNumber\n"
                + "a,a@x.io,+91 98765-43210\n"
                + "b,b@x.io,+SUM(A1)\n"
                + "+919876543210,c@x.io,\n");

        assertThat(rows.get(0).error()).isNull();
        assertThat(rows.get(0).values().get("mobileNumber")).isEqualTo("+91 98765-43210");
        assertThat(rows.get(1).error()).isNotNull();
        assertThat(rows.get(2).error()).isNotNull();
    }

    @Test
    void acceptsExactlyTheRowLimit() {
        assertThat(parse(HEADER + "a,b\n".repeat(BulkCsvParser.MAX_ROWS))).hasSize(BulkCsvParser.MAX_ROWS);
    }

    private List<BulkCsvParser.Row> parse(String csv) {
        return parser.parse("users.csv", csv.getBytes(StandardCharsets.UTF_8));
    }

    private void rejected(String name, String csv) {
        assertThatThrownBy(() -> parser.parse(name, csv.getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(ApiException.class);
    }
}
