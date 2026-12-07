import type { RiskLevelType } from "../api/types";

export function RiskGauge({ score, riskLevel }: { score: number; riskLevel?: RiskLevelType }) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const radius = 72;
  const circumference = Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  const effectiveLevel: RiskLevelType =
    riskLevel || (clamped >= 70 ? "High" : clamped >= 35 ? "Medium" : "Low");

  let stroke = "#10b981";
  if (effectiveLevel === "High") {
    stroke = "#ef4444";
  } else if (effectiveLevel === "Medium") {
    stroke = "#f59e0b";
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: "0.35rem" }}>
      <svg
        role="img"
        aria-label={`Fleet risk score ${clamped} out of 100 (${effectiveLevel} Risk)`}
        viewBox="0 0 180 105"
        style={{ inlineSize: "190px", blockSize: "110px" }}
      >
        <path
          d="M 18 92 A 72 72 0 0 1 162 92"
          fill="none"
          stroke="#1e293b"
          strokeWidth="14"
          strokeLinecap="round"
        />
        <path
          d="M 18 92 A 72 72 0 0 1 162 92"
          fill="none"
          stroke={stroke}
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 350ms ease, stroke 250ms ease" }}
        />
        <text
          x="90"
          y="74"
          textAnchor="middle"
          fill="#f1f5f9"
          fontSize="28"
          fontWeight="700"
          fontFamily="var(--font-mono)"
        >
          {clamped}
        </text>
        <text x="90" y="96" textAnchor="middle" fill={stroke} fontSize="11" fontWeight="700">
          {`${effectiveLevel.toUpperCase()} RISK`}
        </text>
      </svg>
    </div>
  );
}
