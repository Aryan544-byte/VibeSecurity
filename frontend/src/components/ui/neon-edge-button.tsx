import React from 'react';
import { Zap } from 'lucide-react';
import { cn } from '@/lib/utils';

export interface NeonEdgeButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  children?: React.ReactNode;
  speed?: number;
  glow?: boolean;
  neonColor?: 'emerald' | 'amber' | 'white' | 'blue';
  icon?: React.ReactNode;
  hideIcon?: boolean;
  size?: 'sm' | 'md' | 'lg';
  fullWidth?: boolean;
  as?: React.ElementType;
  to?: string;
  href?: string;
}

export const NeonEdgeButton: React.FC<NeonEdgeButtonProps> = ({
  children = 'Deploy preview',
  speed = 1,
  glow = true,
  neonColor = 'emerald',
  icon,
  hideIcon = false,
  size = 'md',
  fullWidth = false,
  as,
  to,
  href,
  className,
  ...props
}) => {
  const Component = (as ?? (to || href ? 'a' : 'button')) as React.ElementType;
  const duration = `${3 / speed}s`;

  const beamColors = {
    emerald: 'conic-gradient(from 0deg at 50% 50%, transparent 0deg, transparent 270deg, #00D68F 340deg, transparent 360deg)',
    amber: 'conic-gradient(from 0deg at 50% 50%, transparent 0deg, transparent 270deg, #F59E0B 340deg, transparent 360deg)',
    white: 'conic-gradient(from 0deg at 50% 50%, transparent 0deg, transparent 270deg, rgba(255,255,255,0.9) 340deg, transparent 360deg)',
    blue: 'conic-gradient(from 0deg at 50% 50%, transparent 0deg, transparent 270deg, #3B82F6 340deg, transparent 360deg)',
  };

  const glowColors = {
    emerald: 'shadow-[0_0_24px_-6px_rgba(0,214,143,0.55)]',
    amber: 'shadow-[0_0_24px_-6px_rgba(245,158,11,0.55)]',
    white: 'shadow-[0_0_24px_-10px_rgba(255,255,255,0.4)]',
    blue: 'shadow-[0_0_24px_-6px_rgba(59,130,246,0.55)]',
  };

  const iconColors = {
    emerald: 'text-[#00D68F]',
    amber: 'text-amber-400',
    white: 'text-neutral-200',
    blue: 'text-blue-400',
  };

  const sizeStyles = {
    sm: {
      btn: 'min-h-9 rounded-lg text-xs',
      inner: 'min-h-[34px] rounded-[7px] px-3.5 py-1.5',
      icon: 'h-3.5 w-3.5',
    },
    md: {
      btn: 'min-h-11 rounded-[10px] text-sm',
      inner: 'min-h-[42px] rounded-[9px] px-5 py-2.5',
      icon: 'h-4 w-4',
    },
    lg: {
      btn: 'min-h-12 rounded-xl text-base',
      inner: 'min-h-[46px] rounded-[11px] px-6 py-3',
      icon: 'h-5 w-5',
    },
  };

  const currentSize = sizeStyles[size];

  return (
    <Component
      type={as === 'button' || (!to && !href) ? 'button' : undefined}
      to={to}
      href={href}
      className={cn(
        'focus-ring group relative inline-flex items-center justify-center overflow-hidden p-[1px] font-bold text-white transition-all cursor-pointer active:scale-[0.98]',
        currentSize.btn,
        fullWidth && 'w-full',
        glow && glowColors[neonColor],
        className
      )}
      {...props}
    >
      <style>{`
        @keyframes easyui-neon-rotate {
          0% { transform: rotate(0deg); }
          100% { transform: rotate(360deg); }
        }
        @media (prefers-reduced-motion: reduce) {
          .easyui-neon-beam { animation: none !important; opacity: 0.4 !important; }
        }
      `}</style>

      {/* Dynamic Animated Border Beam */}
      <span
        aria-hidden="true"
        className="pointer-events-none absolute -inset-[200%] overflow-hidden"
      >
        <span
          className="easyui-neon-beam absolute inset-0 block"
          style={{
            background: beamColors[neonColor],
            animation: `easyui-neon-rotate ${duration} linear infinite`,
          }}
        />
      </span>

      {/* Button Interior Surface */}
      <span
        className={cn(
          'relative z-10 inline-flex w-full items-center justify-center gap-2 bg-[#060A0E] transition-colors group-hover:bg-[#0C1219]',
          currentSize.inner
        )}
      >
        {!hideIcon && (
          <span className="transition-transform duration-300 group-hover:scale-110">
            {icon || <Zap className={cn(currentSize.icon, iconColors[neonColor])} />}
          </span>
        )}
        <span className="select-none tracking-tight">{children}</span>
      </span>
    </Component>
  );
};
