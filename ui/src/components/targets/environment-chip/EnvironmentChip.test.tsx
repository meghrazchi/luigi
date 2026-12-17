import { render, screen } from "@testing-library/react";

import { EnvironmentChip, ScopeWindowText } from "./EnvironmentChip";

describe("EnvironmentChip", () => {
  it("environment_chip_flags_production", () => {
    render(
      <>
        <EnvironmentChip environment="production" />
        <EnvironmentChip environment="staging" />
        <ScopeWindowText isAuthorizedNow>15 Jan</ScopeWindowText>
        <ScopeWindowText isAuthorizedNow={false}>1 Nov</ScopeWindowText>
      </>,
    );
    expect(screen.getByText("production")).toBeInTheDocument();
    expect(screen.getByText("factory")).toBeInTheDocument();
    expect(screen.getByText("staging")).toBeInTheDocument();
    expect(screen.getByText("Valid until 15 Jan")).toBeInTheDocument();
    expect(screen.getByText("Outside its window (ends 1 Nov)")).toBeInTheDocument();
  });
});
