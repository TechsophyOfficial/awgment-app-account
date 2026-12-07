package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.springframework.stereotype.Service;

/** {@code UC-BULK-04}: the retrying operator's live authority is checked before anything is re-queued. */
@Service
public class BulkRetryService {

    private final BulkUploadService uploadService;
    private final BulkUserWorker worker;
    private final BulkRowWriter writer;

    public BulkRetryService(BulkUploadService uploadService, BulkUserWorker worker, BulkRowWriter writer) {
        this.uploadService = uploadService;
        this.worker = worker;
        this.writer = writer;
    }

    public void retry(Long documentId, CallerPrincipal caller) {
        Long operatorId = uploadService.requireActiveOperator(caller).getId();
        if (worker.liveOperator(caller.tenantRealm(), operatorId) == null) {
            throw new ApiException(ApiErrorCode.ACCESS_DENIED, "You may no longer create users.");
        }
        writer.requeue(documentId, operatorId, caller.subject());
    }
}
