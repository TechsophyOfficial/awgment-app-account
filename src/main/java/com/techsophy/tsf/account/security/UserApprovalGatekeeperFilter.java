package com.techsophy.tsf.account.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.idp.TrustedIdpEvaluator;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UrlPathHelper;

import java.io.IOException;
import java.util.Map;
import java.util.Objects;

/**
 * Fail-closed approval and returning-IdP admission gatekeeper filter ({@code UC-AUTH-03}).
 * Executes immediately after {@link TenantContextCleanupFilter} so {@link TenantContext}
 * is bound for Hibernate schema routing, admitting verified service accounts, public probes,
 * platform routes, and {@code POST /accounts/v2/onboarding/session} while blocking unstaged,
 * pending, rejected, disabled, or IdP-revoked human requests.
 */
@Component
public class UserApprovalGatekeeperFilter extends OncePerRequestFilter {

    private static final String ONBOARDING_SESSION_PATH = "/accounts/v2/onboarding/session";
    private static final String HEALTH_LIVENESS_PATH = "/actuator/health/liveness";
    private static final String HEALTH_READINESS_PATH = "/actuator/health/readiness";
    private static final String PLATFORM_TENANTS_PATH = "/accounts/v2/tenants";
    private static final String PLATFORM_TENANTS_PREFIX = "/accounts/v2/tenants/";
    private static final UrlPathHelper URL_PATH_HELPER = createUrlPathHelper();
    private static final Map<String, String> SECURITY_HEADERS = Map.of(
            "X-Content-Type-Options", "nosniff",
            "X-Frame-Options", "DENY",
            "Cache-Control", "no-cache, no-store, max-age=0, must-revalidate",
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'",
            "Referrer-Policy", "no-referrer",
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    );

    private final UserRepository userRepository;
    private final TrustedIdpEvaluator trustedIdpEvaluator;
    private final ServiceAccountPrincipalDetector serviceAccountDetector;
    private final ObjectMapper objectMapper;

    public UserApprovalGatekeeperFilter(
            UserRepository userRepository,
            TrustedIdpEvaluator trustedIdpEvaluator,
            ServiceAccountPrincipalDetector serviceAccountDetector,
            ObjectMapper objectMapper) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.trustedIdpEvaluator = Objects.requireNonNull(trustedIdpEvaluator, "trustedIdpEvaluator must not be null");
        this.serviceAccountDetector = Objects.requireNonNull(
                serviceAccountDetector, "serviceAccountDetector must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null
                || !authentication.isAuthenticated()
                || !(authentication instanceof JwtAuthenticationToken jwtAuth)) {
            filterChain.doFilter(request, response);
            return;
        }

        if (TenantContext.DEFAULT_TENANT.equals(TenantContext.getTenantId())) {
            filterChain.doFilter(request, response);
            return;
        }

        String normalizedPath = normalizePath(request);
        if (isBypassedPath(request.getMethod(), normalizedPath)) {
            filterChain.doFilter(request, response);
            return;
        }

        Jwt jwt = jwtAuth.getToken();
        if (serviceAccountDetector.isVerifiedServiceAccount(jwt)) {
            filterChain.doFilter(request, response);
            return;
        }

        String subject = jwt.getSubject() != null ? jwt.getSubject().trim() : "";
        if (subject.isEmpty()) {
            writeProblem(request, response, ApiErrorCode.ACCESS_PENDING_APPROVAL,
                    "User onboarding is required before accessing tenant resources.");
            return;
        }

        UserEntity user = userRepository.findByKeycloakSub(subject).orElse(null);
        if (user == null || user.getStatus() == UserStatus.PENDING_APPROVAL) {
            writeProblem(request, response, ApiErrorCode.ACCESS_PENDING_APPROVAL,
                    "User account is pending administrator approval.");
            return;
        }
        if (user.getStatus() == UserStatus.REJECTED) {
            writeProblem(request, response, ApiErrorCode.ACCESS_REJECTED,
                    "User account access has been rejected.");
            return;
        }
        if (user.getStatus() == UserStatus.DISABLED) {
            writeProblem(request, response, ApiErrorCode.ACCESS_DISABLED,
                    "User account is disabled.");
            return;
        }

        try {
            trustedIdpEvaluator.assertReturningUserAdmitted(user, jwt);
        } catch (ApiException ex) {
            writeProblem(request, response, ex.errorCode(), ex.getMessage());
            return;
        }

        filterChain.doFilter(request, response);
    }

    private void writeProblem(
            HttpServletRequest request,
            HttpServletResponse response,
            ApiErrorCode errorCode,
            String detail) throws IOException {
        ProblemDetailFactory.writeServletProblem(
                objectMapper,
                request,
                response,
                errorCode,
                detail,
                SECURITY_HEADERS
        );
    }

    private static boolean isBypassedPath(String method, String path) {
        if (path.contains("..")) {
            return false;
        }
        boolean isHealthProbe = ("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method))
                && (HEALTH_LIVENESS_PATH.equals(path) || HEALTH_READINESS_PATH.equals(path));
        if (isHealthProbe
                || PLATFORM_TENANTS_PATH.equals(path)
                || path.startsWith(PLATFORM_TENANTS_PREFIX)) {
            return true;
        }
        return "POST".equalsIgnoreCase(method) && ONBOARDING_SESSION_PATH.equals(path);
    }

    private static String normalizePath(HttpServletRequest request) {
        String resolved = URL_PATH_HELPER.getPathWithinApplication(request);
        if (resolved == null || resolved.isEmpty()) {
            return "";
        }
        return resolved.replaceAll("/+", "/");
    }

    private static UrlPathHelper createUrlPathHelper() {
        UrlPathHelper helper = new UrlPathHelper();
        helper.setUrlDecode(true);
        helper.setRemoveSemicolonContent(true);
        return helper;
    }
}
