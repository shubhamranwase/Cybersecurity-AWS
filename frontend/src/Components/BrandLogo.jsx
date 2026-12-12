import { useId } from 'react';

export default function BrandLogo({ size = 24 }) {
  const uid = useId();
  const silverId = `${uid}-silver`;
  const cobaltId = `${uid}-cobalt`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={silverId} x1="5" y1="3" x2="15" y2="29" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#e2e8f0" />
          <stop offset="100%" stopColor="#64748b" />
        </linearGradient>
        <linearGradient id={cobaltId} x1="17" y1="3" x2="27" y2="29" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38bdf8" />
          <stop offset="100%" stopColor="#2563eb" />
        </linearGradient>
      </defs>

      <path
        d="M15.2 3.2L5.2 9V23L15.2 28.8V24.2L9.2 20.7V11.3L15.2 7.8V3.2Z"
        fill={`url(#${silverId})`}
      />
      <path
        d="M16.8 3.2L26.8 9V23L16.8 28.8V24.2L22.8 20.7V11.3L16.8 7.8V3.2Z"
        fill={`url(#${cobaltId})`}
      />
      <path
        d="M16 11.4L20.5 20.6H18.1L16 16L13.9 20.6H11.5L16 11.4Z"
        fill="#f8fafc"
      />
    </svg>
  );
}
