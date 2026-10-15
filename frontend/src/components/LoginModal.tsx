import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Login, LoginFormData } from '@/components/ui/login';
import { useAuth } from '@/context/AuthContext';
import { toast } from 'sonner';

interface LoginModalProps {
  isOpen: boolean;
  onClose: () => void;
  defaultMode?: 'signin' | 'signup';
}

export function LoginModal({ isOpen, onClose, defaultMode = 'signin' }: LoginModalProps) {
  const { signInWithEmail, signUpWithEmail, signInWithGoogle } = useAuth();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (data: LoginFormData) => {
    setError(null);
    setLoading(true);
    try {
      if (data.mode === 'signup') {
        await signUpWithEmail(data.email, data.password);
        toast.success('Account created! Please check your email to confirm.');
      } else {
        await signInWithEmail(data.email, data.password);
        toast.success('Welcome back!');
      }
      onClose();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      setError(msg);
      toast.error(msg);
    } finally {
      setLoading(false);
    }
  };

  const handleSocialLogin = async (provider: 'github' | 'google') => {
    setError(null);
    if (provider === 'google') {
      try {
        await signInWithGoogle();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : 'Google sign in failed');
      }
    } else {
      toast.error('GitHub authentication is not configured yet.');
    }
  };

  return (
    <AnimatePresence>
      {isOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          {/* Backdrop */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 bg-black/75 backdrop-blur-md cursor-pointer"
          />

          {/* Modal Container */}
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: 12 }}
            transition={{ type: 'spring', stiffness: 350, damping: 28 }}
            className="relative z-10 w-full max-w-md"
          >
            <Login
              defaultMode={defaultMode}
              isLoading={loading}
              error={error}
              onSubmit={handleSubmit}
              onSocialLogin={handleSocialLogin}
              onClose={onClose}
              onForgotPassword={() => {
                toast.info('Password reset is available on the main login page or support.');
              }}
            />
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
