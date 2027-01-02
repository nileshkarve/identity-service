package com.savannah.identity.service;
import java.util.UUID;

public interface IdempotencyCoordinator {
    public Decision begin( UUID applicationId, String oauthClientId, String operation, String key, byte[] requestHash);
    public void complete(UUID recordId, int responseStatus, String responseBody);
    public void fail(UUID recordId);
    public record Decision(
            Kind kind,
            UUID recordId,
            Integer responseStatus,
            String responseBody) {
        public static Decision acquired(UUID id) {
            return new Decision(Kind.ACQUIRED, id, null, null);
        }
        public static Decision replay(Integer status, String body) {
            return new Decision(Kind.REPLAY, null, status, body);
        }
        public static Decision inProgress() {
            return new Decision(Kind.IN_PROGRESS, null, null, null);
        }
    }

    public enum Kind { ACQUIRED, REPLAY, IN_PROGRESS }
}
