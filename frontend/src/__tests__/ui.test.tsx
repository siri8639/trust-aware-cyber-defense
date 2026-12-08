import { AxiosError, AxiosHeaders } from "axios";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { Measures, ModeBadge, fmt } from "../components/ui";
import { describeError } from "../services/api";

afterEach(cleanup);

describe("Measures", () => {
  it("shows the five measures under separate labels, confidence never as a number", () => {
    render(<Measures trust={87.142} coverage={0.7} detection={0.9116} severity="high" />);
    for (const label of ["Trust score", "Coverage", "Confidence", "Detection confidence", "Severity"]) {
      expect(screen.getByText(label)).toBeTruthy();
    }
    expect(screen.getByText("Not yet quantified")).toBeTruthy();
    expect(screen.getByText("87.14")).toBeTruthy();
    expect(screen.getByText("0.7")).toBeTruthy();
  });

  it("shows missing values as a dash, never as zero", () => {
    render(<Measures trust={null} coverage={undefined} detection={0.5} severity={null} />);
    expect(screen.getAllByText("—")).toHaveLength(2);
  });
});

describe("labels and formatting", () => {
  it("labels every data mode", () => {
    render(<ModeBadge mode="demo" />);
    expect(screen.getByText("demo")).toBeTruthy();
    render(<ModeBadge mode={null} />);
    expect(screen.getByText("unknown mode")).toBeTruthy();
  });

  it("formats numbers without inventing precision", () => {
    expect(fmt(0.75)).toBe("0.75");
    expect(fmt(12)).toBe("12");
    expect(fmt(null)).toBe("—");
    expect(fmt(true)).toBe("yes");
  });
});

describe("describeError", () => {
  it("uses the backend's error message and request id", () => {
    const error = new AxiosError("bad", "ERR_BAD_REQUEST", undefined, undefined, {
      status: 413, statusText: "", headers: {}, config: { headers: new AxiosHeaders() },
      data: { error: { code: "upload_too_large", message: "the upload is larger than the 100 MB limit", request_id: "abc" } },
    });
    expect(describeError(error)).toBe("the upload is larger than the 100 MB limit (request abc)");
  });

  it("explains an unreachable backend", () => {
    expect(describeError(new AxiosError("network", "ERR_NETWORK"))).toBe("Cannot reach the backend. Is it running on port 8000?");
  });
});
