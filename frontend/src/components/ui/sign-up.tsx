'use client';

import React, { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { User, Mail, Lock, ArrowRight, AlertCircle, Sparkles, Eye, EyeOff, Check } from 'lucide-react';
import { cn } from '@/lib/utils';
import { motionTransitions } from '@/lib/motion-tokens';
import { Alert, AlertDescription } from './alert';
import { NeonEdgeButton } from './neon-edge-button';

export interface SignUpFormData {
  name: string;
  email: string;
  password: string;
  confirmPassword?: string;
  agreeToTerms: boolean;
}

export interface SignUpProps {
  /** Card header title */
  title?: string;
  /** Card header description / subtitle */
  description?: string;
  /** Custom logo or icon displayed above title */
  logo?: React.ReactNode;
  /** Server error message */
  error?: string | null;
  /** Submission loading state */
  isLoading?: boolean;
  /** Form submission callback */
  onSubmit?: (data: SignUpFormData) => void | Promise<void>;
  /** Callback when "Sign in" redirect link is clicked */
  onSignInClick?: () => void;
  /** Show social sign-up SSO buttons */
  showSocialSignUp?: boolean;
  /** Callback when social login provider is clicked */
  onSocialSignUp?: (provider: 'github' | 'google') => void;
  /** Require password confirmation field */
  requireConfirmPassword?: boolean;
  /** Custom terms of service link URL or text */
  termsText?: React.ReactNode;
  /** Custom text for switch to sign in */
  signInText?: string;
  /** Additional container styling */
  className?: string;
}

export const SignUp: React.FC<SignUpProps> = ({
  title = 'Create an account',
  description = 'Join VibeSecurity to audit and secure your applications',
  logo = (
    <div className="w-10 h-10 rounded-xl bg-[#141B22] border border-white/10 flex items-center justify-center text-[#00D68F] shadow-sm">
      <Sparkles className="w-5 h-5 text-[#00D68F]" />
    </div>
  ),
  error,
  isLoading = false,
  onSubmit,
  onSignInClick,
  showSocialSignUp = true,
  onSocialSignUp,
  requireConfirmPassword = true,
  termsText,
  signInText = 'Already have an account? Sign in',
  className,
}) => {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [agreeToTerms, setAgreeToTerms] = useState(false);
  const [validationErrors, setValidationErrors] = useState<Record<string, string | undefined>>({});

  // Password strength calculation
  const getPasswordStrength = (pass: string) => {
    if (!pass) return 0;
    let score = 0;
    if (pass.length >= 8) score += 1;
    if (/[A-Z]/.test(pass)) score += 1;
    if (/[0-9]/.test(pass)) score += 1;
    if (/[^A-Za-z0-9]/.test(pass)) score += 1;
    return score; // 0 to 4
  };

  const strength = getPasswordStrength(password);
  const strengthLabels = ['Weak', 'Fair', 'Good', 'Strong'];

  const validate = () => {
    const errors: Record<string, string> = {};

    if (!name.trim()) {
      errors.name = 'Full name is required';
    }

    if (!email.trim()) {
      errors.email = 'Email address is required';
    } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      errors.email = 'Please enter a valid email address';
    }

    if (!password) {
      errors.password = 'Password is required';
    } else if (password.length < 8) {
      errors.password = 'Password must be at least 8 characters';
    }

    if (requireConfirmPassword) {
      if (!confirmPassword) {
        errors.confirmPassword = 'Please confirm your password';
      } else if (confirmPassword !== password) {
        errors.confirmPassword = 'Passwords do not match';
      }
    }

    if (!agreeToTerms) {
      errors.terms = 'You must accept the terms and privacy policy';
    }

    setValidationErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!validate()) return;
    if (onSubmit) {
      onSubmit({ name, email, password, confirmPassword, agreeToTerms });
    }
  };

  return (
    <div
      className={cn(
        'w-full max-w-md mx-auto rounded-2xl border border-white/10 bg-[#0B1015]/95 p-6 sm:p-8 shadow-[0_20px_50px_rgba(0,0,0,0.7)] relative overflow-hidden backdrop-blur-xl transition-all duration-300',
        className
      )}
    >
      {/* Top subtle atmospheric glow */}
      <div
        className="absolute top-0 left-1/2 -translate-x-1/2 w-3/4 h-24 bg-gradient-to-b from-[#00D68F]/15 to-transparent blur-2xl pointer-events-none"
        aria-hidden="true"
      />

      {/* Header */}
      <div className="flex flex-col items-center text-center mb-6 relative z-10">
        {logo && <div className="mb-3.5">{logo}</div>}
        <h2 className="text-xl sm:text-2xl font-bold text-white tracking-tight">
          {title}
        </h2>
        {description && (
          <p className="text-xs sm:text-sm text-neutral-400 mt-1.5 leading-relaxed max-w-xs">
            {description}
          </p>
        )}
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

      {/* Social Sign Up Options */}
      {showSocialSignUp && (
        <div className="space-y-3 mb-5">
          <div className="grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => onSocialSignUp?.('github')}
              className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-full bg-[#141B22] border border-white/10 hover:border-white/20 text-xs font-semibold text-white hover:bg-[#1A232D] active:scale-[0.98] transition-all cursor-pointer"
            >
              <svg className="w-3.5 h-3.5 fill-current" viewBox="0 0 24 24">
                <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z" />
              </svg>
              <span>GitHub</span>
            </button>
            <button
              type="button"
              onClick={() => onSocialSignUp?.('google')}
              className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-full bg-[#141B22] border border-white/10 hover:border-white/20 text-xs font-semibold text-white hover:bg-[#1A232D] active:scale-[0.98] transition-all cursor-pointer"
            >
              <svg className="w-3.5 h-3.5" viewBox="0 0 24 24">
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
              Or sign up with email
            </span>
          </div>
        </div>
      )}

      {/* Main Sign-Up Form */}
      <form onSubmit={handleSubmit} className="space-y-3.5">
        {/* Full Name */}
        <div className="space-y-1.5">
          <label className="block text-xs font-semibold text-neutral-300">
            Full Name <span className="text-rose-400">*</span>
          </label>
          <div className="relative">
            <User className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-400" />
            <input
              type="text"
              placeholder="Jane Doe"
              autoComplete="name"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                if (validationErrors.name) {
                  setValidationErrors((prev) => ({ ...prev, name: undefined }));
                }
              }}
              className={cn(
                'w-full rounded-full border bg-[#141B22] py-2.5 pl-10 pr-4 text-sm text-white placeholder:text-neutral-500 outline-none transition-all',
                validationErrors.name
                  ? 'border-rose-500/60 focus:border-rose-500'
                  : 'border-white/10 focus:border-[#00D68F] focus:bg-[#161F28]'
              )}
            />
          </div>
          {validationErrors.name && (
            <p className="text-[11px] text-rose-400 flex items-center gap-1 pt-0.5">
              <AlertCircle className="w-3 h-3" />
              <span>{validationErrors.name}</span>
            </p>
          )}
        </div>

        {/* Email Address */}
        <div className="space-y-1.5">
          <label className="block text-xs font-semibold text-neutral-300">
            Email Address <span className="text-rose-400">*</span>
          </label>
          <div className="relative">
            <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-400" />
            <input
              type="email"
              placeholder="name@company.com"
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

        {/* Password */}
        <div className="space-y-1.5">
          <label className="block text-xs font-semibold text-neutral-300">
            Password <span className="text-rose-400">*</span>
          </label>
          <div className="relative">
            <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-400" />
            <input
              type={showPassword ? 'text' : 'password'}
              placeholder="At least 8 characters"
              autoComplete="new-password"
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
              onClick={() => setShowPassword(!showPassword)}
              className="absolute right-3.5 top-1/2 -translate-y-1/2 text-neutral-400 hover:text-white transition-colors cursor-pointer"
            >
              {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>

          {/* Password Strength Indicator */}
          {password.length > 0 && (
            <div className="pt-1.5 space-y-1">
              <div className="flex gap-1 h-1">
                {[1, 2, 3, 4].map((step) => (
                  <div
                    key={step}
                    className={cn(
                      'flex-1 rounded-full transition-colors duration-200',
                      strength >= step
                        ? step === 1
                          ? 'bg-[#FF7A7A]'
                          : step === 2
                          ? 'bg-[#F59E0B]'
                          : step === 3
                          ? 'bg-[#38BDF8]'
                          : 'bg-[#00D68F]'
                        : 'bg-white/10'
                    )}
                  />
                ))}
              </div>
              <div className="flex justify-between items-center text-[10px] font-mono text-neutral-400">
                <span>Strength</span>
                <span className="text-neutral-200">{strengthLabels[strength - 1] || 'Weak'}</span>
              </div>
            </div>
          )}
          {validationErrors.password && (
            <p className="text-[11px] text-rose-400 flex items-center gap-1 pt-0.5">
              <AlertCircle className="w-3 h-3" />
              <span>{validationErrors.password}</span>
            </p>
          )}
        </div>

        {/* Confirm Password */}
        {requireConfirmPassword && (
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold text-neutral-300">
              Confirm Password <span className="text-rose-400">*</span>
            </label>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-400" />
              <input
                type={showConfirmPassword ? 'text' : 'password'}
                placeholder="Re-enter your password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => {
                  setConfirmPassword(e.target.value);
                  if (validationErrors.confirmPassword) {
                    setValidationErrors((prev) => ({ ...prev, confirmPassword: undefined }));
                  }
                }}
                className={cn(
                  'w-full rounded-full border bg-[#141B22] py-2.5 pl-10 pr-10 text-sm text-white placeholder:text-neutral-500 outline-none transition-all',
                  validationErrors.confirmPassword
                    ? 'border-rose-500/60 focus:border-rose-500'
                    : 'border-white/10 focus:border-[#00D68F] focus:bg-[#161F28]'
                )}
              />
              <button
                type="button"
                onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                className="absolute right-3.5 top-1/2 -translate-y-1/2 text-neutral-400 hover:text-white transition-colors cursor-pointer"
              >
                {showConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
            {validationErrors.confirmPassword && (
              <p className="text-[11px] text-rose-400 flex items-center gap-1 pt-0.5">
                <AlertCircle className="w-3 h-3" />
                <span>{validationErrors.confirmPassword}</span>
              </p>
            )}
          </div>
        )}

        {/* Terms Agreement Checkbox */}
        <div className="pt-1 space-y-1">
          <label className="flex items-start gap-2.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={agreeToTerms}
              onChange={(e) => {
                setAgreeToTerms(e.target.checked);
                if (validationErrors.terms) {
                  setValidationErrors((prev) => ({ ...prev, terms: undefined }));
                }
              }}
              className="sr-only peer"
            />
            <div className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border border-white/20 bg-[#141B22] transition-colors peer-checked:border-[#00D68F] peer-checked:bg-[#00D68F] peer-focus-visible:ring-2 peer-focus-visible:ring-[#00D68F]/50">
              {agreeToTerms && <Check className="h-3 w-3 text-black stroke-[3]" />}
            </div>
            <span className="text-xs text-neutral-400 leading-tight">
              {termsText || (
                <span>
                  I agree to the{' '}
                  <a href="/terms" className="text-white underline underline-offset-2 hover:text-[#00D68F]">
                    Terms of Service
                  </a>{' '}
                  and{' '}
                  <a href="/privacy" className="text-white underline underline-offset-2 hover:text-[#00D68F]">
                    Privacy Policy
                  </a>
                </span>
              )}
            </span>
          </label>
          {validationErrors.terms && (
            <p className="text-[11px] text-rose-400 flex items-center gap-1">
              <AlertCircle className="w-3 h-3" />
              <span>{validationErrors.terms}</span>
            </p>
          )}
        </div>

        {/* Submit Button */}
        <div className="pt-2">
          <NeonEdgeButton
            type="submit"
            neonColor="emerald"
            size="md"
            disabled={isLoading}
            className="w-full justify-center gap-2 font-bold"
          >
            {isLoading ? (
              <span>Creating account...</span>
            ) : (
              <>
                <span>Create Account</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </NeonEdgeButton>
        </div>
      </form>

      {/* Secondary Action */}
      {onSignInClick && (
        <div className="mt-6 text-center pt-4 border-t border-white/10">
          <button
            type="button"
            onClick={onSignInClick}
            className="text-xs text-neutral-400 hover:text-white transition-colors cursor-pointer"
          >
            {signInText}
          </button>
        </div>
      )}
    </div>
  );
};
