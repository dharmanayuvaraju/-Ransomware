import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
  type ChartOptions,
} from "chart.js";

ChartJS.register(
  ArcElement,
  BarElement,
  CategoryScale,
  Filler,
  Legend,
  LineElement,
  LinearScale,
  PointElement,
  Tooltip
);

export const CHART_COLORS = {
  accent: "#4CC3D9",
  accentSoft: "rgba(76, 195, 217, 0.14)",
  high: "#F08A3C",
  highSoft: "rgba(240, 138, 60, 0.14)",
  critical: "#F0524F",
  criticalSoft: "rgba(240, 82, 79, 0.22)",
  ok: "#3FB68B",
  grid: "rgba(230, 232, 235, 0.06)",
  tick: "#5B6370",
  text: "#E6E8EB",
  tooltipBg: "#161A20",
  tooltipBorder: "#2A313B",
};

const REDUCED_MOTION =
  typeof window !== "undefined" &&
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export function baseLineOptions(hasAnimated: boolean): ChartOptions<"line"> {
  return {
    responsive: true,
    maintainAspectRatio: false,
    animation: hasAnimated || REDUCED_MOTION ? false : { duration: 150 },
    interaction: { mode: "index", intersect: false },
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: CHART_COLORS.tooltipBg,
        borderColor: CHART_COLORS.tooltipBorder,
        borderWidth: 1,
        titleColor: CHART_COLORS.text,
        bodyColor: "#8B93A1",
        padding: 10,
        displayColors: true,
        boxPadding: 4,
      },
    },
    scales: {
      x: {
        grid: { display: false },
        border: { display: false },
        ticks: {
          color: CHART_COLORS.tick,
          font: { family: "JetBrains Mono, monospace", size: 11 },
          maxTicksLimit: 7,
          maxRotation: 0,
        },
      },
      y: {
        beginAtZero: true,
        border: { display: false },
        grid: { color: CHART_COLORS.grid },
        ticks: {
          color: CHART_COLORS.tick,
          font: { family: "JetBrains Mono, monospace", size: 11 },
          maxTicksLimit: 5,
        },
      },
    },
    elements: {
      point: { radius: 0, hoverRadius: 4, hitRadius: 10 },
      line: { tension: 0.28, borderWidth: 1.75 },
    },
  };
}

export function baseBarOptions(hasAnimated: boolean): ChartOptions<"bar"> {
  return {
    responsive: true,
    maintainAspectRatio: false,
    animation: hasAnimated || REDUCED_MOTION ? false : { duration: 150 },
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: CHART_COLORS.tooltipBg,
        borderColor: CHART_COLORS.tooltipBorder,
        borderWidth: 1,
        titleColor: CHART_COLORS.text,
        bodyColor: "#8B93A1",
        padding: 10,
      },
    },
    scales: {
      x: {
        grid: { display: false },
        border: { display: false },
        ticks: {
          color: CHART_COLORS.tick,
          font: { family: "JetBrains Mono, monospace", size: 11 },
        },
      },
      y: {
        beginAtZero: true,
        border: { display: false },
        grid: { color: CHART_COLORS.grid },
        ticks: {
          precision: 0,
          color: CHART_COLORS.tick,
          font: { family: "JetBrains Mono, monospace", size: 11 },
          maxTicksLimit: 5,
        },
      },
    },
  };
}

export function baseDoughnutOptions(hasAnimated: boolean): ChartOptions<"doughnut"> {
  return {
    responsive: true,
    maintainAspectRatio: false,
    cutout: "78%",
    animation: hasAnimated || REDUCED_MOTION ? false : { duration: 150 },
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: CHART_COLORS.tooltipBg,
        borderColor: CHART_COLORS.tooltipBorder,
        borderWidth: 1,
        titleColor: CHART_COLORS.text,
        bodyColor: "#8B93A1",
        padding: 10,
      },
    },
  };
}
