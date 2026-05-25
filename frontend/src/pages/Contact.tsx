import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";
import { Mail, MessageSquare, Clock, Send } from "lucide-react";

export default function Contact() {
  return (
    <div className="min-h-screen bg-[#060A0E] text-foreground font-sans">
      <NavBar />
      
      <div className="pt-24 pb-16 px-4 max-w-6xl mx-auto animate-fade-in-up">
        {/* Header */}
        <div className="text-center mb-16">
          <h1 className="text-4xl font-extrabold tracking-tight text-white mb-4">
            Contact Us
          </h1>
          <p className="text-[#8B8BA7] max-w-2xl mx-auto">
            Have a question, found a bug, or interested in partnering? Drop us a message and we'll get back to you within 24 hours.
          </p>
        </div>

        <div className="grid md:grid-cols-3 gap-8">
          {/* Left Column - Contact Info */}
          <div className="space-y-4">
            {/* Email Card */}
            <div className="rounded-2xl border border-[#1E1E2E] bg-[#111118]/80 p-6 flex flex-col items-start backdrop-blur-sm">
              <div className="mb-4 flex h-10 w-10 items-center justify-center rounded-xl bg-[#00D68F]/10 text-[#00D68F]">
                <Mail className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-bold text-white mb-1">Email</h3>
              <a href="mailto:hello@vibesecurity.io" className="text-sm text-[#8B8BA7] hover:text-[#00D68F] transition-colors">
                hello@vibesecurity.io
              </a>
            </div>

            {/* Discord Card */}
            <div className="rounded-2xl border border-[#1E1E2E] bg-[#111118]/80 p-6 flex flex-col items-start backdrop-blur-sm">
              <div className="mb-4 flex h-10 w-10 items-center justify-center rounded-xl bg-[#00D68F]/10 text-[#00D68F]">
                <MessageSquare className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-bold text-white mb-1">Discord</h3>
              <p className="text-sm text-[#8B8BA7] mb-3 leading-relaxed">
                Join our community for real-time support and discussions.
              </p>
              <a href="#" className="text-sm font-semibold text-[#00D68F] hover:text-[#00D68F]/80 transition-colors inline-flex items-center gap-1">
                Join Server ↗
              </a>
            </div>

            {/* Response Time Card */}
            <div className="rounded-2xl border border-[#1E1E2E] bg-[#111118]/80 p-6 flex flex-col items-start backdrop-blur-sm">
              <div className="mb-4 flex h-10 w-10 items-center justify-center rounded-xl bg-[#00D68F]/10 text-[#00D68F]">
                <Clock className="h-5 w-5" />
              </div>
              <h3 className="text-sm font-bold text-white mb-1">Response Time</h3>
              <p className="text-sm text-[#8B8BA7] leading-relaxed">
                We typically respond within 24 hours. Pro users get priority support with 4-hour response times.
              </p>
            </div>
          </div>

          {/* Right Column - Form */}
          <div className="md:col-span-2 rounded-2xl border border-[#1E1E2E] bg-[#111118]/80 p-8 backdrop-blur-sm">
            <form className="space-y-6" onSubmit={(e) => e.preventDefault()}>
              <div className="grid sm:grid-cols-2 gap-6">
                <div>
                  <label className="mb-2 block text-xs font-semibold text-[#8B8BA7]">
                    Your Name
                  </label>
                  <input
                    type="text"
                    placeholder="John Doe"
                    className="w-full rounded-lg border border-[#1E1E2E] bg-[#16161F] py-3 px-4 text-sm text-white placeholder:text-[#8B8BA7]/40 outline-none transition-all focus:border-[#00D68F] focus:bg-[#111118]"
                  />
                </div>
                <div>
                  <label className="mb-2 block text-xs font-semibold text-[#8B8BA7]">
                    Email Address
                  </label>
                  <input
                    type="email"
                    placeholder="you@example.com"
                    className="w-full rounded-lg border border-[#1E1E2E] bg-[#16161F] py-3 px-4 text-sm text-white placeholder:text-[#8B8BA7]/40 outline-none transition-all focus:border-[#00D68F] focus:bg-[#111118]"
                  />
                </div>
              </div>

              <div>
                <label className="mb-2 block text-xs font-semibold text-[#8B8BA7]">
                  Topic
                </label>
                <select className="w-full appearance-none rounded-lg border border-[#1E1E2E] bg-[#16161F] py-3 px-4 text-sm text-white outline-none transition-all focus:border-[#00D68F] focus:bg-[#111118]">
                  <option value="" disabled selected>Select a topic...</option>
                  <option value="support">Technical Support</option>
                  <option value="billing">Billing Inquiry</option>
                  <option value="bug">Report a Bug</option>
                  <option value="partnership">Partnership</option>
                  <option value="other">Other</option>
                </select>
              </div>

              <div>
                <label className="mb-2 block text-xs font-semibold text-[#8B8BA7]">
                  Message
                </label>
                <textarea
                  rows={5}
                  placeholder="Tell us what's on your mind..."
                  className="w-full resize-none rounded-lg border border-[#1E1E2E] bg-[#16161F] py-3 px-4 text-sm text-white placeholder:text-[#8B8BA7]/40 outline-none transition-all focus:border-[#00D68F] focus:bg-[#111118]"
                />
                <div className="mt-2 flex justify-between text-[10px] text-[#8B8BA7]">
                  <span>Max 500 characters</span>
                  <span>0/500</span>
                </div>
              </div>

              <button
                type="submit"
                className="flex w-full items-center justify-center gap-2 rounded-md bg-[#00D68F] py-3.5 text-sm font-bold text-[#060A0E] transition-all hover:bg-[#00D68F]/90"
              >
                <Send className="h-4 w-4" />
                Send Message
              </button>
            </form>
          </div>
        </div>
      </div>
      
      <Footer />
    </div>
  );
}
