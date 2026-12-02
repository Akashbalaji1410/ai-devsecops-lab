import './ProjectDocumentation.css';

export default function ProjectDocumentation() {
  return (
    <section id="project-documentation" className="section-wrap project-documentation" aria-labelledby="project-documentation-title">
      <header>
        <h2 id="project-documentation-title">AI DevSecOps project walkthrough</h2>
        <p>Watch the GitHub scan and hosted assessment workflows, and explore the system architecture.</p>
      </header>

      <div className="project-documentation-media">
        <figure>
          <video controls playsInline preload="metadata" aria-label="AI DevSecOps walkthrough">
            <source src="/project-documentation/walkthrough.mp4" type="video/mp4" />
          </video>
          <figcaption>Watch the walkthrough</figcaption>
        </figure>
        <figure>
          <a href="/project-documentation/architecture.svg" target="_blank" rel="noreferrer">
            <img src="/project-documentation/architecture.svg" width="1200" height="910" loading="lazy" alt="Architecture diagram showing GitHub authorization, Vercel Firewall, Redis quota, the six worker engines, Executive PDF export, and the separate AI staging path" />
          </a>
          <figcaption><a href="/project-documentation/architecture.svg" target="_blank" rel="noreferrer">Open the full-size architecture diagram ↗</a></figcaption>
        </figure>
      </div>

    </section>
  );
}
