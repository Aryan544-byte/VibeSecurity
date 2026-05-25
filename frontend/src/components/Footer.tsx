import { Link } from "react-router-dom";
import { Github, Twitter, Disc as Discord } from "lucide-react"; // Using Disc as a placeholder for Discord if lucide-react doesn't have it

export function Footer() {
  return (
    <footer className="border-t border-border/40 bg-[#060A0E] pt-16 pb-8">
      <div className="container mx-auto px-6">
        <div className="grid gap-12 md:grid-cols-4 lg:grid-cols-5">
          {/* Brand & Socials */}
          <div className="lg:col-span-2">
            <div className="mb-4 flex items-center gap-2">
              <div className="flex h-7 w-7 items-center justify-center rounded-lg shadow-glow-sm overflow-hidden">
                <img src="/logo.png" alt="VibeSecurity Logo" className="h-full w-full object-cover" />
              </div>
              <span className="text-lg font-bold tracking-tight">
                VibeSecurity
              </span>
            </div>
            <p className="mb-6 max-w-sm text-sm leading-relaxed text-muted-foreground">
              Automated security scanning for modern developers. Ship secure code, sleep better at night.
            </p>
            <div className="flex gap-4">
              <a href="#" className="flex h-10 w-10 items-center justify-center rounded-md border border-border bg-card/50 text-muted-foreground transition-colors hover:bg-card hover:text-foreground">
                <Github className="h-5 w-5" />
              </a>
              <a href="#" className="flex h-10 w-10 items-center justify-center rounded-md border border-border bg-card/50 text-muted-foreground transition-colors hover:bg-card hover:text-foreground">
                <Twitter className="h-5 w-5" />
              </a>
              <a href="#" className="flex h-10 w-10 items-center justify-center rounded-md border border-border bg-card/50 text-muted-foreground transition-colors hover:bg-card hover:text-foreground">
                <Discord className="h-5 w-5" />
              </a>
            </div>
          </div>

          {/* Product Links */}
          <div>
            <h4 className="mb-4 text-xs font-semibold uppercase tracking-wider text-foreground">Product</h4>
            <ul className="space-y-3 text-sm text-muted-foreground">
              <li><Link to="/audit" className="hover:text-primary transition-colors">Run a Scan</Link></li>
              <li><Link to="/dashboard" className="hover:text-primary transition-colors">Dashboard</Link></li>
              <li><a href="/#pricing" className="hover:text-primary transition-colors">Pricing</a></li>
            </ul>
          </div>

          {/* Resources Links */}
          <div>
            <h4 className="mb-4 text-xs font-semibold uppercase tracking-wider text-foreground">Resources</h4>
            <ul className="space-y-3 text-sm text-muted-foreground">
              <li><Link to="/contact" className="hover:text-primary transition-colors">Contact Us</Link></li>
              <li><Link to="/privacy" className="hover:text-primary transition-colors">Privacy Policy</Link></li>
              <li><Link to="/terms" className="hover:text-primary transition-colors">Terms of Service</Link></li>
            </ul>
          </div>

          {/* Scans Links */}
          <div>
            <h4 className="mb-4 text-xs font-semibold uppercase tracking-wider text-foreground">Scans</h4>
            <ul className="space-y-3 text-sm text-muted-foreground">
              <li><span className="hover:text-primary transition-colors cursor-pointer">API Key Exposure</span></li>
              <li><span className="hover:text-primary transition-colors cursor-pointer">Database Security</span></li>
              <li><span className="hover:text-primary transition-colors cursor-pointer">CORS Misconfig</span></li>
              <li><span className="hover:text-primary transition-colors cursor-pointer">RLS Policies</span></li>
              <li><span className="hover:text-primary transition-colors cursor-pointer">SSRF Detection</span></li>
            </ul>
          </div>
        </div>

        {/* Bottom Bar */}
        <div className="mt-16 flex flex-col items-center justify-between border-t border-border/40 pt-8 text-xs text-muted-foreground md:flex-row">
          <p>© {new Date().getFullYear()} VibeSecurity. All rights reserved.</p>
          <p className="mt-4 md:mt-0">Built for developers who move fast and ship secure.</p>
        </div>
      </div>
    </footer>
  );
}
