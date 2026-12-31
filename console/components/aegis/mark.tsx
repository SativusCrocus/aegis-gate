export function Mark({ className = "size-8" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true">
      <rect x="5" y="6" width="2.4" height="20" className="fill-current" />
      <rect x="24.6" y="6" width="2.4" height="20" className="fill-current" />
      <rect x="5" y="6" width="22" height="2.4" className="fill-current" />
      <circle cx="16" cy="18.5" r="3.1" className="fill-copper" />
    </svg>
  );
}
