"use client";

import * as React from "react";

import { ShieldCheckIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { OpSecCheck, OpSecReport } from "@/lib/types";

const statusClass: Record<OpSecCheck["status"], string> = {
  ok: "border-emerald-500/40 text-emerald-600 dark:text-emerald-400",
  note: "border-border text-muted-foreground",
  warn: "border-amber-500/50 text-amber-700 dark:text-amber-400",
  critical: "border-destructive/50 text-destructive",
  unknown: "border-border text-muted-foreground",
};

function Summaries({ report }: { report: OpSecReport }) {
  return (
    <span className="text-xs text-muted-foreground">
      {t("{ok} ok · {note} notes · {warn} warnings · {critical} critical · {unknown} unknown", {
        ok: report.summary.ok,
        note: report.summary.note,
        warn: report.summary.warn,
        critical: report.summary.critical,
        unknown: report.summary.unknown,
      })}
    </span>
  );
}

function CheckList({ checks }: { checks: OpSecCheck[] }) {
  return (
    <div className="space-y-3">
      {checks.map((c) => (
        <div key={c.id} className="space-y-1 border-t pt-3 first:border-t-0 first:pt-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-medium">{t(c.title)}</span>
            <span
              className={`rounded border px-1.5 py-0.5 text-[10px] uppercase tracking-wide ${statusClass[c.status]}`}
            >
              {t(c.status)}
            </span>
          </div>
          <p className="text-xs text-muted-foreground">{t(c.detail)}</p>
          {c.remediation ? (
            <p className="text-xs text-muted-foreground">
              <span className="font-medium text-foreground">{t("Fix")}: </span>
              {t(c.remediation)}
            </p>
          ) : null}
        </div>
      ))}
    </div>
  );
}

export function OpSecCard() {
  const [report, setReport] = React.useState<OpSecReport | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  const [activeReport, setActiveReport] = React.useState<OpSecReport | null>(null);
  const [activeBusy, setActiveBusy] = React.useState(false);
  const [activeError, setActiveError] = React.useState("");

  const load = React.useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      setReport(await api.opsecCheck());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }, []);

  const runActive = React.useCallback(async () => {
    setActiveBusy(true);
    setActiveError("");
    try {
      setActiveReport(await api.opsecActiveCheck());
    } catch (e) {
      setActiveError((e as Error).message);
    } finally {
      setActiveBusy(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  return (
    <Card data-testid="opsec-check-settings">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4" />
          {t("OpSec check")}
        </CardTitle>
        <CardDescription>
          {t(
            "Configuration-only audit for IP/DNS exposure and HTTP fingerprints. It reads the live settings and environment; it does not send test traffic to a target or a third party.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          {report ? (
            <Summaries report={report} />
          ) : (
            <span className="text-xs text-muted-foreground">{t("Not checked yet.")}</span>
          )}
          <Button size="sm" variant="outline" onClick={load} disabled={busy}>
            {busy ? t("Checking…") : t("Run check")}
          </Button>
        </div>
        {error ? (
          <p role="alert" className="break-words text-sm text-destructive">
            {error}
          </p>
        ) : null}
        {report ? <CheckList checks={report.checks} /> : null}

        <div className="space-y-3 border-t pt-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-sm font-medium">{t("Active probes")}</div>
              <p className="text-xs text-muted-foreground">
                {t(
                  "Sends requests only to the echo/DNS endpoints you configured. Use it to verify the actual egress IP, DNS resolver and IPv6 path.",
                )}
              </p>
            </div>
            <Button size="sm" variant="outline" onClick={runActive} disabled={activeBusy}>
              {activeBusy ? t("Checking…") : t("Run active check")}
            </Button>
          </div>
          {activeReport ? <Summaries report={activeReport} /> : null}
          {activeError ? (
            <p role="alert" className="break-words text-sm text-destructive">
              {activeError}
            </p>
          ) : null}
          {activeReport ? <CheckList checks={activeReport.checks} /> : null}
        </div>
      </CardContent>
    </Card>
  );
}
