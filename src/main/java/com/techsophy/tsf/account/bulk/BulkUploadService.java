package com.techsophy.tsf.account.bulk;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code UC-BULK-01}: validates a whole upload and stages it. All Keycloak calls happen before the database
 * transaction; if Keycloak cannot be reached nothing is saved.
 */
@Service
public class BulkUploadService {

    private final BulkCsvParser parser;
    private final BulkRowValidator rowValidator;
    private final BulkUploadWriter writer;
    private final UserRepository userRepository;
    private final IdGeneratorImpl idGenerator;

    public BulkUploadService(BulkCsvParser parser, BulkRowValidator rowValidator, BulkUploadWriter writer,
                             UserRepository userRepository, IdGeneratorImpl idGenerator) {
        this.parser = parser;
        this.rowValidator = rowValidator;
        this.writer = writer;
        this.userRepository = userRepository;
        this.idGenerator = idGenerator;
    }

    /** Returns the id of the staged upload. */
    public Long upload(String fileName, byte[] content, CallerPrincipal caller) {
        UserEntity operator = requireActiveOperator(caller);
        Map<Integer, Map<String, String>> raw = new LinkedHashMap<>();
        for (BulkCsvParser.Row row : parser.parse(fileName, content)) {
            Map<String, String> values = new LinkedHashMap<>(row.values());
            if (row.error() != null) {
                values.put(BulkRowValidator.PARSE_ERROR, row.error());
            }
            raw.put(row.rowNumber(), values);
        }

        long documentId = idGenerator.nextId().longValue();
        List<BulkUserEntity> staged = rowValidator.validate(raw, caller).stream()
                .map(r -> entity(documentId, r, raw.get(r.rowNumber())))
                .toList();

        BulkBatchEntity batch = new BulkBatchEntity();
        batch.setDocumentId(documentId);
        batch.setFileName(fileName);
        batch.setTotalRows(staged.size());
        batch.setOperatorId(operator.getId());
        batch.setStatus(staged.stream().allMatch(r -> r.getStatus() == BulkRowStatus.FAILED)
                ? BulkBatchStatus.COMPLETED_WITH_ERRORS : BulkBatchStatus.QUEUED);
        batch.setCreatedBy(caller.subject());
        batch.setUpdatedBy(caller.subject());
        writer.save(batch, staged, caller.subject());
        return documentId;
    }

    UserEntity requireActiveOperator(CallerPrincipal caller) {
        return userRepository.findByKeycloakSub(caller.subject())
                .filter(u -> u.getStatus() == UserStatus.ACTIVE)
                .orElseThrow(() -> new ApiException(ApiErrorCode.ACCESS_DENIED,
                        "Bulk upload requires an active user account for the caller."));
    }

    private BulkUserEntity entity(long documentId, BulkRowValidator.Result result, Map<String, String> values) {
        BulkUserEntity e = new BulkUserEntity();
        e.setId(idGenerator.nextId().longValue());
        e.setDocumentId(documentId);
        e.setRowNumber(result.rowNumber());
        e.setProvisioningKey("bulk:" + documentId + ":" + result.rowNumber());
        e.setIdentitySource(IdentitySource.EXTERNAL_IDP.name().equals(values.get("identitySource"))
                ? IdentitySource.EXTERNAL_IDP : IdentitySource.KEYCLOAK_LOCAL);
        e.setIdpAlias(truncate(values.get("idpAlias"), 100));
        e.setUserData(new LinkedHashMap<>(values));
        e.setStatus(result.error() == null ? BulkRowStatus.CREATED : BulkRowStatus.FAILED);
        e.setErrorMessage(truncate(result.error(), 1000));
        return e;
    }

    static String truncate(String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
