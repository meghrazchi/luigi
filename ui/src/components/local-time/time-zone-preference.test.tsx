import { act, render, renderHook, screen } from "@testing-library/react";

import { LocalTime } from "./LocalTime";
import {
  browserTimeZone,
  isValidTimeZone,
  readTimeZonePreference,
  storeTimeZonePreference,
  timeZonePreferenceKey,
  useTimeZonePreference,
} from "./time-zone-preference";

afterEach(() => {
  window.localStorage.clear();
});

describe("time zone preference", () => {
  it("time_zone_validation_accepts_iana_names_only", () => {
    expect(isValidTimeZone("Europe/Berlin")).toBe(true);
    expect(isValidTimeZone("Mars/Olympus")).toBe(false);
    expect(isValidTimeZone("  ")).toBe(false);
  });

  it("time_zone_preference_is_stored_read_and_forgotten", () => {
    expect(readTimeZonePreference()).toBeNull();
    storeTimeZonePreference("Asia/Tokyo");
    expect(window.localStorage.getItem(timeZonePreferenceKey)).toBe("Asia/Tokyo");
    expect(readTimeZonePreference()).toBe("Asia/Tokyo");
    storeTimeZonePreference(null);
    expect(readTimeZonePreference()).toBeNull();
  });

  it("time_zone_preference_ignores_an_invalid_stored_value", () => {
    window.localStorage.setItem(timeZonePreferenceKey, "Nowhere/Land");
    expect(readTimeZonePreference()).toBeNull();
  });

  it("time_zone_preference_without_storage_lives_in_memory", () => {
    const spy = vi.spyOn(window, "localStorage", "get").mockImplementation(() => {
      throw new Error("blocked");
    });
    storeTimeZonePreference("America/New_York");
    expect(readTimeZonePreference()).toBe("America/New_York");
    storeTimeZonePreference(null);
    expect(readTimeZonePreference()).toBeNull();
    spy.mockRestore();
  });

  it("use_time_zone_preference_follows_changes", () => {
    const { result, unmount } = renderHook(useTimeZonePreference);
    expect(result.current).toBeNull();
    act(() => {
      storeTimeZonePreference("Europe/Paris");
    });
    expect(result.current).toBe("Europe/Paris");
    unmount();
  });

  it("browser_time_zone_is_a_valid_zone", () => {
    expect(isValidTimeZone(browserTimeZone())).toBe(true);
  });

  it("local_time_uses_the_preference_unless_a_zone_is_given", () => {
    storeTimeZonePreference("Asia/Tokyo");
    render(<LocalTime utc="2026-12-15T10:00:53Z" locale="en-GB" />);
    expect(screen.getByText(/19:00:53/)).toBeInTheDocument();
  });
});
