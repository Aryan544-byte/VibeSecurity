import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";

export default function Terms() {
  return (
    <div className="min-h-screen bg-[#060A0E] text-foreground font-sans">
      <NavBar />
      
      <div className="pt-24 pb-24 px-4 max-w-4xl mx-auto animate-fade-in-up">
        {/* Header */}
        <div className="mb-12">
          <h1 className="text-4xl font-extrabold tracking-tight text-white mb-3">
            Terms of Service
          </h1>
          <p className="text-sm text-[#8B8BA7]">
            Last updated: May 25, 2026
          </p>
        </div>

        {/* Content */}
        <div className="space-y-10 text-[15px] leading-relaxed text-[#8B8BA7]">
          
          <section>
            <h2 className="text-xl font-bold text-white mb-4">1. Acceptance of Terms</h2>
            <p>
              By accessing or using VibeSecurity ("the Service"), you agree to be bound by these Terms of Service. If you do not agree to these terms, you may not use the Service. We reserve the right to update these terms at any time, and continued use of the Service constitutes acceptance of any changes.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">2. Description of Service</h2>
            <p>
              VibeSecurity is a security scanning and auditing tool that analyzes web applications for vulnerabilities. The Service is provided on an "as is" basis. While we strive to provide accurate and comprehensive security assessments, we cannot guarantee that all vulnerabilities will be detected. The Service should be used as one component of a broader security strategy.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">3. Authorized Use</h2>
            <p className="mb-4">
              You agree to use VibeSecurity only for lawful purposes and in compliance with all applicable laws and regulations. Specifically, you agree that:
            </p>
            <ul className="list-disc pl-5 space-y-3">
              <li>You will only scan websites and applications that you own or have explicit permission to test.</li>
              <li>You will not use the Service to conduct unauthorized penetration testing or malicious attacks.</li>
              <li>You will not attempt to disrupt, overload, or compromise the Service itself.</li>
              <li>You will not use the Service to scan targets for the purpose of exploiting discovered vulnerabilities.</li>
              <li>You are responsible for securing proper authorization before scanning any third-party assets.</li>
            </ul>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">4. Account Responsibilities</h2>
            <p>
              You are responsible for maintaining the confidentiality of your account credentials and for all activities that occur under your account. You agree to notify us immediately of any unauthorized access or use of your account.
            </p>
          </section>

        </div>
      </div>
      
      <Footer />
    </div>
  );
}
