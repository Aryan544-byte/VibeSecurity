import { NavBar } from "@/components/NavBar";
import { Footer } from "@/components/Footer";

export default function Privacy() {
  return (
    <div className="min-h-screen bg-[#060A0E] text-foreground font-sans">
      <NavBar />
      
      <div className="pt-24 pb-24 px-4 max-w-4xl mx-auto animate-fade-in-up">
        {/* Header */}
        <div className="mb-12">
          <h1 className="text-4xl font-extrabold tracking-tight text-white mb-3">
            Privacy Policy
          </h1>
          <p className="text-sm text-[#8B8BA7]">
            Last updated: May 25, 2026
          </p>
        </div>

        {/* Content */}
        <div className="space-y-10 text-[15px] leading-relaxed text-[#8B8BA7]">
          
          <section>
            <h2 className="text-xl font-bold text-white mb-4">1. Information We Collect</h2>
            <p className="mb-4">
              When you use VibeSecurity, we collect the following types of information to provide and improve our security scanning services:
            </p>
            <ul className="list-disc pl-5 space-y-3">
              <li><strong className="text-white">Account Information:</strong> Your name, email address, and authentication credentials when you create an account.</li>
              <li><strong className="text-white">Scan Data:</strong> URLs you submit for scanning, scan results, and vulnerability findings. This data is processed to generate your security reports.</li>
              <li><strong className="text-white">Usage Data:</strong> Information about how you interact with our platform, including pages visited, features used, and scan frequency.</li>
              <li><strong className="text-white">Payment Information:</strong> Billing details processed securely through Stripe. We do not store full credit card numbers on our servers.</li>
            </ul>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">2. How We Use Your Information</h2>
            <p className="mb-4">
              We use the collected information for the following purposes:
            </p>
            <ul className="list-disc pl-5 space-y-3">
              <li>To provide, maintain, and improve our security scanning services</li>
              <li>To generate detailed vulnerability reports based on your scan targets</li>
              <li>To communicate with you about your account, updates, and security alerts</li>
              <li>To process payments and manage subscriptions</li>
            </ul>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">3. Data Storage and Security</h2>
            <p className="mb-4">
              We implement industry-standard security measures to protect your data:
            </p>
            <ul className="list-disc pl-5 space-y-3">
              <li>All data is encrypted in transit using TLS 1.3 and at rest using AES-256 encryption.</li>
              <li>Scan results are stored in isolated databases with strict access controls.</li>
              <li>We conduct regular security audits and penetration testing on our own infrastructure.</li>
              <li>Authentication credentials are hashed using bcrypt with appropriate salting.</li>
            </ul>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">4. Data Retention</h2>
            <p>
              Free tier users: Scan history is retained for 7 days. Pro users: Scan history is retained indefinitely while your subscription remains active. You may request deletion of your data at any time by contacting us at privacy@vibesecurity.io. Upon account deletion, all associated data will be permanently removed within 30 days.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">5. Third-Party Services</h2>
            <p>
              VibeSecurity uses the following third-party services that may process limited data: Stripe for payment processing, Supabase for database and authentication infrastructure, and Vercel for application hosting. Each third-party provider maintains its own privacy policy and security practices. We do not sell your personal data to third parties.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">6. Your Rights</h2>
            <p>
              Depending on your jurisdiction, you may have the right to access, correct, delete, or port your personal data. You may also have the right to restrict or object to certain processing activities. To exercise these rights, contact us at privacy@vibesecurity.io. We will respond to all requests within 30 days.
            </p>
          </section>

          <section>
            <h2 className="text-xl font-bold text-white mb-4">7. Contact</h2>
            <p>
              If you have questions about this Privacy Policy or our data practices, please contact us at privacy@vibesecurity.io or through our contact form.
            </p>
          </section>

        </div>
      </div>
      
      <Footer />
    </div>
  );
}
