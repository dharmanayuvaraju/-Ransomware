export function BrandMark({ className = "snl-brand-mark" }: { className?: string }) {
  return (
    <svg
      className={className}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
    >
      <rect width="32" height="32" rx="7" fill="#111418" />
      <rect x="0.75" y="0.75" width="30.5" height="30.5" rx="6.25" stroke="#1F242C" strokeWidth="1.5" />
      <path
        d="M16 5.5L24.5 9V15.4C24.5 20.85 20.85 25.1 16 26.75C11.15 25.1 7.5 20.85 7.5 15.4V9L16 5.5Z"
        stroke="#4CC3D9"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M12.5 16.2L15 18.7L19.8 13.5"
        stroke="#E6E8EB"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
