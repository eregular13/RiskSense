import { parseCsvRecords, parseJsonRecords, stripBom } from "./index";

const BOM = "\uFEFF";

describe("stripBom", () => {
  it("removes a leading UTF-8 BOM and leaves other text intact", () => {
    expect(stripBom(`${BOM}hello`)).toBe("hello");
    expect(stripBom("hello")).toBe("hello");
  });
});

describe("parseCsvRecords", () => {
  it("parses a BOM-prefixed CSV with quoted embedded commas and newlines", () => {
    const csv = `${BOM}Name,Note\r\n"Ann","Line1, still line1\nLine2"\r\n`;
    const rows = parseCsvRecords(csv);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ name: "Ann" });
    expect(rows[0]!.note).toBe("Line1, still line1\nLine2");
  });

  it("handles doubled-quote escaping", () => {
    const rows = parseCsvRecords('Col\n"a ""quoted"" value"\n');
    expect(rows[0]!.col).toBe('a "quoted" value');
  });

  it("skips preamble/title rows before the header when headerHints are given", () => {
    const csv = [
      "Purple Knight Report",
      "Generated 2026-08-24",
      "",
      "Category,Indicator,Severity",
      "Kerberos Security,Kerberoastable accounts,High",
    ].join("\n");
    const rows = parseCsvRecords(csv, { headerHints: ["indicator", "category"] });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ category: "Kerberos Security", indicator: "Kerberoastable accounts" });
  });

  it("returns an empty array for blank input", () => {
    expect(parseCsvRecords("")).toEqual([]);
    expect(parseCsvRecords("   \n  \n")).toEqual([]);
  });
});

describe("parseJsonRecords", () => {
  it("reads a BOM-prefixed array and lowercases keys/stringifies values", () => {
    const rows = parseJsonRecords(`${BOM}[{"Indicator":"X","Affected Objects":4}]`, ["indicators"]);
    expect(rows).toEqual([{ indicator: "X", "affected objects": "4" }]);
  });

  it("reads an array nested under one of the provided keys", () => {
    const rows = parseJsonRecords('{"indicators":[{"Name":"Y"}]}', ["indicators", "findings"]);
    expect(rows).toEqual([{ name: "Y" }]);
  });

  it("returns an empty array when no recognized array is present", () => {
    expect(parseJsonRecords('{"meta":{}}', ["indicators"])).toEqual([]);
  });

  it("parses newline-delimited JSON (JSONL) from subfinder/httpx/shodan", () => {
    const rows = parseJsonRecords('{"host":"a.com","source":"crtsh"}\n{"host":"b.com"}\n', ["hosts"]);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ host: "a.com", source: "crtsh" });
    expect(rows[1]).toMatchObject({ host: "b.com" });
  });

  it("flattens nested objects and arrays into dotted keys (real nested exports)", () => {
    const rows = parseJsonRecords(
      '[{"finding_info":{"title":"X"},"resources":[{"uid":"r1"}],"cloud":{"provider":"aws"}}]',
      ["findings"],
    );
    expect(rows[0]).toMatchObject({
      "finding_info.title": "X",
      "resources.0.uid": "r1",
      "resources.uid": "r1",
      "cloud.provider": "aws",
    });
  });
});
