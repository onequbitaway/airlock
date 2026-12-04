import { api, type Details, type Session, type SessionPackage, specOf } from "../src/core/api.ts";
import type { NetEvent } from "../src/core/network.ts";
import {
  type Finding,
  type PackageReport,
  phaseName,
  type Verdict,
  worst,
} from "../src/core/report.ts";
import { nameOf } from "../src/core/scan.ts";
import { icon } from "./icons.ts";

type Status = Verdict | "scanning" | "unchecked" | "skipped";

const SERVER = location.origin;
const VERDICTS: Record<Verdict, { title: string; text: string }> = {
  malicious: {
    title: "A package tried to send a secret out",
    text: "Airlock stops an install with this verdict.",
  },
  suspicious: {
    title: "A package touched secrets or startup files",
    text: "Airlock stops an install with this verdict.",
  },
  review: {
    title: "A package did things that packages seldom do",
    text: "Read the findings. In a terminal, Airlock asks before the install continues.",
  },
  clean: {
    title: "Airlock saw nothing bad",
    text: "Airlock lets the install continue.",
  },
};
const LABELS: Record<string, string> = {
  malicious: "Malicious",
  suspicious: "Suspicious",
  review: "Review",
  clean: "Clean",
  scanning: "Scanning",
  unchecked: "Not checked",
  skipped: "Not installed",
  critical: "Critical",
  high: "High",
  medium: "Medium",
  info: "Info",
};
const ORDER: Status[] = [
  "malicious",
  "suspicious",
  "review",
  "unchecked",
  "scanning",
  "clean",
  "skipped",
];

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

function h(tag: string, className = "", ...children: (Node | string | false | undefined)[]) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  for (const c of children) if (c) e.append(c);
  return e;
}

/** A status: a colored dot and a word. */
function status(value: Status | Finding["severity"]) {
  return h("span", `status ${value}`, h("span", "dot"), LABELS[value] ?? value);
}

function fail(error: unknown) {
  const box = $("error");
  box.hidden = false;
  box.replaceChildren(
    icon("alert"),
    h("span", "", String(error instanceof Error ? error.message : error)),
  );
}

const bytes = (n: number) => (n < 1024 ? `${n} B` : `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`);

function findingRows(findings: Finding[], days: number) {
  return h(
    "div",
    "subtable findings",
    h(
      "div",
      "subrow head",
      h("span", "", "Severity"),
      h("span", "", "Finding"),
      h("span", "", "When"),
    ),
    ...findings.map((f) =>
      h(
        "div",
        "subrow",
        status(f.severity),
        h("span", "finding-title", f.title),
        h("span", "muted", phaseName(f.phase, days)),
        f.detail && h("pre", "detail", f.detail),
      ),
    ),
  );
}

function networkRows(events: NetEvent[]) {
  const tcp = events.filter((e) => e.kind === "tcp");
  if (!tcp.length) return undefined;
  return h(
    "div",
    "subtable network",
    h(
      "div",
      "subrow head",
      h("span", "", "Network"),
      h("span", "", "Host"),
      h("span", "", "Traffic"),
    ),
    ...tcp.map((e) =>
      h(
        "div",
        "subrow",
        h(
          "span",
          `status ${e.allowed ? "clean" : "malicious"}`,
          h("span", "dot"),
          e.allowed ? "Allowed" : "Blocked",
        ),
        h("span", "mono", `${e.host}:${e.port}`),
        h("span", "mono muted", `${bytes(e.sent)} out · ${bytes(e.received)} in`),
      ),
    ),
  );
}

function statusOf(p: SessionPackage, r: PackageReport | undefined): Status {
  if (p.unchecked) return p.unchecked === "platform" ? "skipped" : "unchecked";
  return r?.verdict ?? p.verdict ?? "scanning";
}

function sourceOf(p: SessionPackage, r: PackageReport | undefined) {
  if (p.unchecked)
    return { git: "Git: not scanned", url: "URL: not scanned", platform: "Other platform" }[
      p.unchecked
    ];
  if (r) return "Scanned now";
  if (p.source === "server") return "Known to Airlock";
  if (p.source === "local") return "Your computer";
  return "In queue";
}

function detailsBody(d: Details, days: number) {
  const findings = d.findings.filter((f) => f.severity !== "info");
  return h(
    "div",
    "row-body",
    findings.length > 0 && findingRows(findings, days),
    networkRows(d.network),
    !findings.length && h("p", "muted small", "No findings."),
  );
}

function packageRow(p: SessionPackage, r: PackageReport | undefined, days: number) {
  const value = statusOf(p, r);
  const details: Details | undefined = r ?? p.details;
  const findings = (details?.findings ?? []).filter((f) => f.severity !== "info").length;
  const cells = [
    status(value),
    h("span", "pkg mono", p.name),
    h("span", "mono muted", p.version),
    h("span", "muted", sourceOf(p, r)),
    h("span", `mono num ${findings ? "" : "muted"}`, String(findings)),
  ];
  // The server keeps the findings of its verdicts. The page gets them when the user opens the row.
  const remote = !details && p.source === "server" && p.verdict !== "clean" && p.integrity;
  const hasNet = details?.network.some((e) => e.kind === "tcp");
  if (!findings && !hasNet && !remote)
    return h("div", "row", h("div", "cells", h("span", "caret"), ...cells));
  const row = h(
    "details",
    "row",
    h("summary", "cells", icon("chevron", "caret"), ...cells),
  ) as HTMLDetailsElement;
  if (details) row.append(detailsBody(details, days));
  else if (remote) {
    row.addEventListener(
      "toggle",
      () =>
        api<PackageReport & { days?: number }>(
          SERVER,
          `/api/verdicts/${encodeURIComponent(remote)}`,
        ).then(
          (d) => row.append(detailsBody(d, d.days ?? days)),
          (error) => row.append(h("p", "row-body muted small", String(error))),
        ),
      { once: true },
    );
  }
  row.open = value === "malicious" || value === "suspicious";
  return row;
}

function panel(
  label: string,
  aside: Node | string | false,
  ...body: (Node | string | false | undefined)[]
) {
  return h(
    "section",
    "panel",
    h("header", "panel-head", h("span", "label", label), aside && h("span", "aside", aside)),
    ...body,
  );
}

function render(session: Session, steps: string[], pending: boolean, mine: boolean) {
  const reports = new Map(session.report?.packages.map((r) => [specOf(r), r]));
  const rows = session.packages.map((p) => {
    const r = reports.get(specOf(p));
    return { p, r, status: statusOf(p, r) };
  });
  rows.sort(
    (a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status) || a.p.name.localeCompare(b.p.name),
  );
  const verdicts = rows.flatMap(({ status }) =>
    status === "scanning" || status === "skipped"
      ? []
      : [status === "unchecked" ? "review" : status],
  );
  const verdict = worst(verdicts as Verdict[]);
  const days = session.report?.days ?? 30;
  const queued = rows.filter((x) => x.status === "scanning").length;
  const findings = rows.reduce(
    (n, x) => n + ((x.r ?? x.p.details)?.findings.filter((f) => f.severity !== "info").length ?? 0),
    0,
  );
  const state = pending ? "scanning" : verdict;
  const id = session.id.slice(0, 8);

  const summary = h(
    "section",
    `panel summary ${state}`,
    h(
      "div",
      "summary-main",
      status(state),
      h(
        "h1",
        "",
        pending ? `Scanning ${queued} package${queued === 1 ? "" : "s"}` : VERDICTS[verdict].title,
      ),
      h(
        "p",
        "muted",
        pending
          ? mine
            ? "Keep this tab open and visible. Your terminal waits for the result."
            : "Another tab runs this scan. This page shows the result when it is ready."
          : VERDICTS[verdict].text,
      ),
    ),
    h(
      "dl",
      "kpis",
      ...[
        ["Packages", rows.length],
        ["Known", rows.filter((x) => x.p.verdict).length],
        ["Scanned", session.report?.packages.length ?? 0],
        ["Findings", findings],
        ["Time", session.report ? `${session.report.seconds}s` : "—"],
      ].map(([k, v]) => h("div", "kpi", h("dt", "", String(k)), h("dd", "mono", String(v)))),
    ),
    pending && h("div", "scanbar"),
  );

  const log =
    steps.length > 0 &&
    panel(
      "Scan log",
      `${steps.length} steps`,
      h(
        "ol",
        "log",
        ...steps.map((step, i) => {
          const current = pending && i === steps.length - 1;
          return h(
            "li",
            current ? "current" : "",
            h("span", "mono muted", String(i + 1).padStart(2, "0")),
            h("span", "mark", current ? "›" : "✓"),
            h("span", "", step),
          );
        }),
      ),
    );

  const bad = rows.filter((x) => x.status !== "clean" && x.status !== "skipped");
  const group = (st: "clean" | "skipped", text: string) => {
    const list = rows.filter((x) => x.status === st);
    return (
      list.length > 0 &&
      h(
        "details",
        "row group",
        h(
          "summary",
          "cells",
          icon("chevron", "caret"),
          status(st),
          h("span", "", `${list.length} ${text}${list.length === 1 ? "" : "s"}`),
        ),
        h("div", "", ...list.map(({ p, r }) => packageRow(p, r, days))),
      )
    );
  };
  const clean = rows.filter((x) => x.status === "clean").length;
  const table = panel(
    "Packages",
    `${bad.length} flagged · ${clean} clean`,
    h(
      "div",
      "table",
      h(
        "div",
        "row head",
        h(
          "div",
          "cells",
          h("span", "caret"),
          ...["Status", "Package", "Version", "Source", "Findings"].map((c) => h("span", "", c)),
        ),
      ),
      ...bad.map(({ p, r }) => packageRow(p, r, days)),
      group("clean", "clean package"),
      group("skipped", "package for another platform"),
    ),
  );

  const secrets =
    session.report &&
    panel(
      "Fake secrets in the machine",
      `${session.report.bait.length}`,
      h(
        "div",
        "subtable secrets",
        ...session.report.bait.map((b) =>
          h("div", "subrow", h("span", "", b.label), h("span", "mono muted", b.where)),
        ),
      ),
    );

  const copy = h("button", "button", icon("copy"), "Copy link") as HTMLButtonElement;
  copy.type = "button";
  copy.onclick = async () => {
    await navigator.clipboard.writeText(`${location.origin}${location.pathname}`);
    copy.replaceChildren(icon("check"), "Copied");
  };

  $("check").replaceChildren(
    h(
      "div",
      "crumbs",
      h("span", "mono muted", "Checks"),
      h("span", "muted", "/"),
      h("span", "mono", id),
      h("span", "grow"),
      h("span", "mono muted", new Date(session.createdAt).toLocaleString()),
      copy,
    ),
    summary,
    log || "",
    table,
    secrets || "",
  );
  document.title = pending ? "Scanning · Airlock" : `${LABELS[verdict]} · Airlock`;
}

async function showSession(id: string) {
  $("check").hidden = false;
  const key = new URLSearchParams(location.hash.slice(1)).get("key") ?? "";
  const headers = { "x-airlock-key": key };
  let session = await api<Session>(SERVER, `/api/sessions/${id}`);
  const unknown = session.packages.filter((p) => !p.verdict && !p.unchecked);
  const pending = !session.report && !session.error && unknown.length > 0;
  render(session, session.progress, pending, Boolean(key));
  if (session.error) throw new Error(`The scan stopped: ${session.error}`);
  if (!pending) return;

  if (!key) {
    // This tab has no key, thus another tab runs the scan. Show its progress.
    while (!session.report && !session.error) {
      await new Promise((r) => setTimeout(r, 2000));
      session = await api<Session>(SERVER, `/api/sessions/${id}`);
      render(session, session.progress, !session.report, false);
    }
    if (session.error) throw new Error(`The scan stopped: ${session.error}`);
    return;
  }

  const steps: string[] = [];
  const onStep = (step: string) => {
    steps.push(step);
    render(session, steps, true, true);
    api(SERVER, `/api/sessions/${id}/progress`, { step }, headers).catch(() => {});
  };
  try {
    const { scanInTab } = await import("./scanner.ts");
    session.report = await scanInTab(unknown, onStep);
  } catch (error) {
    await api(SERVER, `/api/sessions/${id}/error`, { message: String(error) }, headers).catch(
      () => {},
    );
    throw error;
  }
  await api(SERVER, `/api/sessions/${id}/report`, session.report, headers).catch(async () => {
    session = await api<Session>(SERVER, `/api/sessions/${id}`);
  });
  render(session, steps, false, true);
}

for (const button of document.querySelectorAll<HTMLButtonElement>("[data-copy]")) {
  button.onclick = () => navigator.clipboard.writeText(button.dataset.copy ?? "");
}

const form = document.querySelector("form") as HTMLFormElement;
form.onsubmit = async (event) => {
  event.preventDefault();
  const specs = String(new FormData(form).get("specs")).split(/\s+/).filter(Boolean);
  const packages = specs.map((spec) => {
    const name = nameOf(spec) ?? spec;
    return { name, version: spec.slice(name.length + 1) || "latest" };
  });
  try {
    const session = await api<Session & { key: string }>(SERVER, "/api/sessions", { packages });
    location.assign(`/s/${session.id}#key=${session.key}`);
  } catch (error) {
    fail(error);
  }
};

const id = /^\/s\/([\w-]{36})$/.exec(location.pathname)?.[1];
if (id) showSession(id).catch(fail);
else $("home").hidden = false;
