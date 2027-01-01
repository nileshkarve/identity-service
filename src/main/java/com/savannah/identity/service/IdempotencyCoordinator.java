package com.savannah.identity.service;
import java.util.UUID;

public interface IdempotencyCoordinator {
    public Decision begin( UUID applicationId, String oauthClientId, String operation, String key, byte[] requestHash);
    public void complete(Decision lease, int responseStatus, String responseBody);
    public void fail(Decision lease);
    public record Decision(
            Kind kind,
            UUID recordId,
            long fence,
            Integer responseStatus,
            String responseBody) {
        public static Decision acquired(UUID id, long fence) {
            return new Decision(Kind.ACQUIRED, id, fence, null, null);
        }
        public static Decision replay(Integer status, String body) {
            return new Decision(Kind.REPLAY, null, -1, status, body);
        }
        public static Decision inProgress() {
            return new Decision(Kind.IN_PROGRESS, null, -1, null, null);
        }
    }

    public enum Kind { ACQUIRED, REPLAY, IN_PROGRESS }
}
