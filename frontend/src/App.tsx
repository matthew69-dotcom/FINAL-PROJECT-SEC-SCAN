import { useState } from "react";
import { scanDomain, type ScanResponse, type Severity } from "./api";

const severityColor: Record<Severity, string> = {
  critical: "bg-red-100 text-red-800 border-red-300",
  high:     "bg-orange-100 text-orange-800 border-orange-300",
  medium:   "bg-yellow-100 text-yellow-800 border-yellow-300",
  low:      "bg-blue-100 text-blue-800 border-blue-300",
  info:     "bg-gray-100 text-gray-700 border-gray-300",
};

const gradeColor: Record<string, string> = {
  "A+": "text-emerald-600", A: "text-emerald-600",
  B: "text-lime-600", C: "text-yellow-600",
  D: "text-orange-600", F: "text-red-600",
};

export default function App() {
  const [domain, setDomain] = useState("example.com");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResponse | null>(null);

  async function onScan(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      setResult(await scanDomain(domain));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50">
      <div className="max-w-3xl mx-auto p-6">
        <header className="mb-8">
          <h1 className="text-3xl font-bold text-slate-900">
            Domain Security Checker
          </h1>
          <p className="text-slate-600 mt-1">
            AI-assisted lightweight scan — MFU 2026
          </p>
        </header>

        <form onSubmit={onScan} className="flex gap-2 mb-8">
          <input
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com"
            className="flex-1 px-4 py-2 rounded-lg border border-slate-300 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          <button
            type="submit"
            disabled={loading}
            className="px-6 py-2 rounded-lg bg-blue-600 text-white font-medium hover:bg-blue-700 disabled:opacity-50"
          >
            {loading ? "Scanning..." : "Scan"}
          </button>
        </form>

        {error && (
          <div className="mb-6 p-4 rounded-lg bg-red-50 border border-red-200 text-red-800">
            {error}
          </div>
        )}

        {result && (
          <div className="space-y-6">
            <div className="bg-white p-6 rounded-xl shadow-sm border border-slate-200">
              <div className="flex items-baseline gap-4">
                <div className={`text-6xl font-bold ${gradeColor[result.grade] ?? ""}`}>
                  {result.grade}
                </div>
                <div className="text-2xl text-slate-600">{result.score}/100</div>
              </div>
              <div className="mt-2 text-slate-700">{result.domain}</div>
              {result.summary && (
                <p className="mt-3 text-slate-600">{result.summary}</p>
              )}
            </div>

            <div>
              <h2 className="text-lg font-semibold text-slate-900 mb-3">Findings</h2>
              <div className="space-y-2">
                {result.findings.map((f) => (
                  <div
                    key={f.id}
                    className={`p-4 rounded-lg border ${severityColor[f.severity]}`}
                  >
                    <div className="flex justify-between items-start gap-3">
                      <div className="font-medium">{f.title}</div>
                      <span className="text-xs uppercase tracking-wide px-2 py-1 rounded bg-white/60">
                        {f.severity}
                      </span>
                    </div>
                    {f.evidence && (
                      <div className="text-sm mt-2 opacity-80">{f.evidence}</div>
                    )}
                    {f.remediation && (
                      <div className="text-sm mt-2">
                        <strong>Fix:</strong> {f.remediation}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="text-xs text-slate-500 text-right">
              app v{result.version.app} · model {result.version.model} · {result.scan_id}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
