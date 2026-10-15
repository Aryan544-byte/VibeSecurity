import React, { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Mail, Lock, ArrowRight, AlertCircle, Eye, EyeOff, X } from 'lucide-react';
import { cn } from '@/lib/utils';
import { motionTransitions } from '@/lib/motion-tokens';
import { Alert, AlertDescription } from './alert';

export interface LoginFormData {
  email: string;
  password: string;
  rememberMe: boolean;
  mode?: 'signin' | 'signup';
}

export interface LoginProps {
  title?: string;
  description?: string;
  logo?: React.ReactNode;
  error?: string | null;
  isLoading?: boolean;
  onSubmit?: (data: LoginFormData) => void | Promise<void>;
  onForgotPassword?: () => void;
  onSignUpClick?: () => void;
  showSocialLogins?: boolean;
  onSocialLogin?: (provider: 'github' | 'google') => void;
  signUpText?: string;
  className?: string;
  onClose?: () => void;
  defaultMode?: 'signin' | 'signup';
}

export const Login: React.FC<LoginProps> = ({
  title,
  description,
  logo,
  error,
  isLoading = false,
  onSubmit,
  onForgotPassword,
  onSignUpClick,
  showSocialLogins = true,
  onSocialLogin,
  signUpText,
  className,
  onClose,
  defaultMode = 'signin',
}) => {
  const [mode, setMode] = useState<'signin' | 'signup'>(defaultMode);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [validationErrors, setValidationErrors] = useState<{ email?: string; password?: string }>({});

  const displayTitle = title ?? (mode === 'signin' ? 'Welcome back' : 'Create an account');
  const displayDescription =
    description ??
    (mode === 'signin'
      ? 'Sign in to access your VibeSecurity workspace'
      : 'Start scanning and securing your applications in seconds');

  const validate = () => {
    const errors: { email?: string; password?: string } = {};
    if (!email.trim()) {
      errors.email = 'Email is required';
    } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      errors.email = 'Please enter a valid email address';
    }

    if (!password) {
      errors.password = 'Password is required';
    } else if (password.length < 6) {
      errors.password = 'Password must be at least 6 characters';
    }

    setValidationErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!validate()) return;
    if (onSubmit) {
      onSubmit({ email, password, rememberMe, mode });
    }
  };

  const toggleMode = () => {
    const nextMode = mode === 'signin' ? 'signup' : 'signin';
    setMode(nextMode);
    setValidationErrors({});
    if (onSignUpClick) {
      onSignUpClick();
    }
  };

  return (
    <div
      className={cn(
        'w-full max-w-md mx-auto rounded-3xl border border-white/10 bg-[#0B1015]/95 p-6 sm:p-8 shadow-[0_25px_60px_-15px_rgba(0,0,0,0.8),0_0_30px_rgba(0,214,143,0.08)] relative overflow-hidden backdrop-blur-2xl transition-all duration-300',
        className
      )}
    >
      {/* Subtle top atmospheric glow */}
      <div
        className="absolute top-0 left-1/2 -translate-x-1/2 w-3/4 h-28 bg-gradient-to-b from-[#00D68F]/15 via-emerald-500/5 to-transparent blur-2xl pointer-events-none"
        aria-hidden="true"
      />

      {/* Close button if in modal */}
      {onClose && (
        <button
          type="button"
          onClick={onClose}
          aria-label="Close"
          className="absolute right-4 top-4 w-8 h-8 rounded-full flex items-center justify-center text-neutral-400 hover:text-white hover:bg-white/10 active:scale-95 transition-all z-20 cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>
      )}

      {/* Header */}
      <div className="flex flex-col items-center text-center mb-6 relative z-10">
        <div className="mb-3.5">
          {logo || (
            <div className="w-12 h-12 rounded-2xl bg-gradient-to-br from-emerald-400/20 to-teal-500/10 border border-[#00D68F]/30 flex items-center justify-center shadow-lg shadow-[#00D68F]/10">
              <img src="/logo.png" alt="VibeSecurity Logo" className="w-7 h-7 object-contain" />
            </div>
          )}
        </div>
        <h2 className="text-xl sm:text-2xl font-bold text-white tracking-tight">
          {displayTitle}
        </h2>
        <p className="text-xs sm:text-sm text-neutral-400 mt-1.5 leading-relaxed max-w-xs">
          {displayDescription}
        </p>
      </div>

      {/* Top Error Alert Banner */}
      {error && (
        <div className="mb-5">
          <Alert tone="danger" className="py-2.5 px-3 text-xs bg-red-500/10 border-red-500/30">
            <AlertDescription className="text-xs text-red-300 font-medium leading-relaxed">
              {error}
            </AlertDescription>
          </Alert>
        </div>
      )}

      {/* Social Login Options */}
      {showSocialLogins && (
        <div className="space-y-3 mb-5">
          <div className="grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => onSocialLogin?.('github')}
              className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-full bg-[#141B22] border border-white/10 hover:border-white/20 text-xs font-semibold text-white hover:bg-[#1A232D] active:scale-[0.98] transition-all cursor-pointer"
            >
              <svg className="w-4 h-4 fill-current" viewBox="0 0 24 24">
                <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z" />
              </svg>
              <span>GitHub</span>
            </button>

            <button
              type="button"
              onClick={() => onSocialLogin?.('google')}
              className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-full bg-[#141B22] border border-white/10 hover:border-white/20 text-xs font-semibold text-white hover:bg-[#1A232D] active:scale-[0.98] transition-all cursor-pointer"
            >
              <svg className="w-4 h-4" viewBox="0 0 24 24">
                <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
                <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
                <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" />
                <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" />
              </svg>
              <span>Google</span>
            </button>
          </div>

          <div className="relative flex items-center justify-center my-4">
            <div className="border-t border-white/10 w-full" />
            <span className="bg-[#0B1015] px-3 text-[10px] uppercase font-mono tracking-widest text-neutral-400 absolute">
              Or continue with
            </span>
          </div>
        </div>
      )}

      {/* Main Form */}
      <form onSubmit={handleSubmit} className="space-y-4">
        {/* Email Field */}
        <div className="space-y-1.5">
          <label className="block text-xs font-semibold text-neutral-300">
            Email <span className="text-rose-400">*</span>
          </label>
          <div className="relative">
            <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-400" />
            <input
              type="email"
              placeholder="you@company.com"
              autoComplete="email"
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                if (validationErrors.email) {
                  setValidationErrors((prev) => ({ ...prev, email: undefined }));
                }
              }}
              className={cn(
                'w-full rounded-full border bg-[#141B22] py-2.5 pl-10 pr-4 text-sm text-white placeholder:text-neutral-500 outline-none transition-all',
                validationErrors.email
                  ? 'border-rose-500/60 focus:border-rose-500'
                  : 'border-white/10 focus:border-[#00D68F] focus:bg-[#161F28]'
              )}
            />
          </div>
          {validationErrors.email && (
            <p className="text-[11px] text-rose-400 flex items-center gap-1 pt-0.5">
              <AlertCircle className="w-3 h-3" />
              <span>{validationErrors.email}</span>
            </p>
          )}
        </div>

        {/* Password Field */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <label className="block text-xs font-semibold text-neutral-300">
              Password <span className="text-rose-400">*</span>
            </label>
            {onForgotPassword && mode === 'signin' && (
              <button
                type="button"
                onClick={onForgotPassword}
                className="text-[11px] text-[#00D68F] hover:text-[#00D68F]/80 transition-colors cursor-pointer font-medium"
              >
                Forgot password?
              </button>
            )}
          </div>
          <div className="relative">
            <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-400" />
            <input
              type={showPassword ? 'text' : 'password'}
              placeholder="••••••••"
              autoComplete={mode === 'signin' ? 'current-password' : 'new-password'}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (validationErrors.password) {
                  setValidationErrors((prev) => ({ ...prev, password: undefined }));
                }
              }}
              className={cn(
                'w-full rounded-full border bg-[#141B22] py-2.5 pl-10 pr-10 text-sm text-white placeholder:text-neutral-500 outline-none transition-all',
                validationErrors.password
                  ? 'border-rose-500/60 focus:border-rose-500'
                  : 'border-white/10 focus:border-[#00D68F] focus:bg-[#161F28]'
              )}
            />
            <button
              type="button"
              onClick={() => setShowPassword((v) => !v)}
              className="absolute right-3.5 top-1/2 -translate-y-1/2 text-neutral-400 hover:text-white cursor-pointer"
            >
              {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
          {validationErrors.password && (
            <p className="text-[11px] text-rose-400 flex items-center gap-1 pt-0.5">
              <AlertCircle className="w-3 h-3" />
              <span>{validationErrors.password}</span>
            </p>
          )}
        </div>

        {/* Remember Me */}
        {mode === 'signin' && (
          <div className="flex items-center gap-2 pt-1">
            <input
              type="checkbox"
              id="remember-me-checkbox"
              checked={rememberMe}
              onChange={(e) => setRememberMe(e.target.checked)}
              className="rounded border-white/20 bg-[#141B22] text-[#00D68F] focus:ring-0 cursor-pointer"
            >
            </input>
            <label htmlFor="remember-me-checkbox" className="text-xs text-neutral-400 select-none cursor-pointer">
              Remember this device
            </label>
          </div>
        )}

        {/* Submit Button */}
        <motion.button
          whileHover={{ scale: 1.01 }}
          whileTap={{ scale: 0.98 }}
          type="submit"
          disabled={isLoading}
          className="w-full mt-2 h-11 flex items-center justify-center gap-2 rounded-full bg-[#00D68F] text-sm font-bold text-[#060A0E] shadow-lg shadow-[#00D68F]/20 hover:bg-[#00D68F]/90 disabled:opacity-60 transition-all cursor-pointer"
        >
          {isLoading ? (
            <span className="h-4 w-4 animate-spin rounded-full border-2 border-[#060A0E] border-t-transparent" />
          ) : (
            <>
              <span>{mode === 'signin' ? 'Sign In' : 'Create Account'}</span>
              <ArrowRight className="w-4 h-4" />
            </>
          )}
        </motion.button>
      </form>

      {/* Secondary Action */}
      <div className="mt-6 text-center pt-4 border-t border-white/10">
        <button
          type="button"
          onClick={toggleMode}
          className="text-xs text-neutral-400 hover:text-white transition-colors cursor-pointer"
        >
          {signUpText ??
            (mode === 'signin'
              ? "Don't have an account? Sign up"
              : 'Already have an account? Sign in')}
        </button>
      </div>
    </div>
  );
};
