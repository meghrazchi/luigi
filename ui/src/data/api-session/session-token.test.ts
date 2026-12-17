import {
  clearSessionToken,
  readSessionToken,
  sessionTokenKey,
  storeSessionToken,
  subscribeSessionToken,
} from "./session-token";

describe("session token", () => {
  it("session_token_lives_in_session_storage_only", () => {
    const listener = vi.fn();
    const unsubscribe = subscribeSessionToken(listener);
    expect(readSessionToken()).toBeNull();
    storeSessionToken("  secret-token\n");
    expect(readSessionToken()).toBe("secret-token");
    expect(window.sessionStorage.getItem(sessionTokenKey)).toBe("secret-token");
    expect(window.localStorage.length).toBe(0);
    clearSessionToken();
    expect(readSessionToken()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(2);
    unsubscribe();
    storeSessionToken("other");
    expect(listener).toHaveBeenCalledTimes(2);
  });

  it("session_token_when_storage_is_blocked_lives_in_memory", () => {
    const blocked = vi.spyOn(window, "sessionStorage", "get").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    expect(readSessionToken()).toBeNull();
    storeSessionToken("memory-token");
    expect(readSessionToken()).toBe("memory-token");
    clearSessionToken();
    expect(readSessionToken()).toBeNull();
    blocked.mockRestore();
  });
});
