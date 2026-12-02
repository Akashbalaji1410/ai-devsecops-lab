
import { useState } from 'react';
import './App.css';
import AssessmentPanel from './components/AssessmentPanel';
import ProjectDocumentation from './components/ProjectDocumentation';

const projects = [
  {
    id: 'osilizer',
    number: '01',
    category: 'RESEARCH',
    title: 'OSILIZER — OSINT Research Paper',
    description:
      'Open-Source Analyzer — a passive website intelligence application and research publication.',
    visual: 'osilizer-visual',
    image: '/images/osint-discovery.webp',
    imageAlt: 'Mint OSINT discovery globe with a digital fingerprint and connected web intelligence sources',
    tags: ['OSINT', 'Web Intelligence', 'Research'],
    details:
      'OSILIZER is a passive website intelligence application presented at the IAS 2021 conference. Read the published research paper for more details.',
    status: 'PUBLICATION',
    link: 'https://link.springer.com/chapter/10.1007/978-3-030-96305-7_49',
  },
  {
    id: 'ai',
    number: '02',
    category: 'AI SECURITY',
    title: 'AI DevSecOps Platform',
    description:
      'An AI application security platform in development, focused on integrating security testing into LLM application workflows.',
    visual: 'ai-visual',
    image: '/images/ai-devsecops-pipeline.webp',
    imageAlt: 'Mint and cyan DevSecOps infinity pipeline protecting an AI neural core with a security shield',
    tags: ['LLM Security', 'Python', 'CI/CD'],
    details:
      'Planned capabilities include prompt-injection testing, sensitive-data leakage checks, and security controls for AI application workflows. The portfolio demonstration uses synthetic data.',
    status: 'IN DEVELOPMENT',
  },
];

const career = [
  {
    date: 'FEB 2025 — JUL 2025',
    company: 'EY',
    role: 'Security Operations Intern',
    location: 'Singapore',
    points: [
      'Automated reporting for 10 business units',
      'Splunk dashboards, SPL searches and log troubleshooting',
      'VAPT risk assessment and OT security awareness',
    ],
  },
  {
    date: 'JAN 2022 — JUL 2024',
    company: 'SECURIN',
    role: 'Security Analyst — VMaaS',
    location: 'India',
    points: [
      'Risk-based vulnerability prioritisation',
      'Security data aggregation across CI/CD tools',
      'Dependabot automation across 70+ repositories',
    ],
  },
  {
    date: 'JUL 2021 — JAN 2022',
    company: 'WIPRO',
    role: 'Project Engineer — SAP ABAP',
    location: 'India',
    points: [
      'Client requirements and sprint delivery',
      'Source-code review and performance improvements',
    ],
  },
  {
    date: 'JUN 2019 — JUL 2019',
    company: 'BRISKINFOSEC',
    role: 'Security Intern',
    location: 'India',
    points: [
      'OSINT reconnaissance and reporting',
      'Website and IP intelligence analysis',
    ],
  },
];

const skills = [
  'Vulnerability Management',
  'Python Automation',
  'Splunk & SIEM',
  'GitHub Actions',
  'SAST / DAST / SCA',
  'Threat Intelligence',
  'Risk Assessment',
  'Cloud Security',
  'OSINT',
  'AI Application Security',
];

function SectionHeading({ number, eyebrow, title }) {
  return (
    <div className="section-heading">
      <span className="section-index">{number} / {eyebrow}</span>
      <h2>{title}</h2>
    </div>
  );
}

function NetworkVisual() {
  return (
    <div className="network-visual" aria-hidden="true">
      <div className="network-grid" />
      <div className="network-orbit orbit-one" />
      <div className="network-orbit orbit-two" />
      <div className="network-orbit orbit-three" />
      <div className="network-core">
        <span className="core-ring">AI</span>
        <span className="core-label">SECURE BY DESIGN</span>
      </div>
      <span className="network-node node-one">LLM</span>
      <span className="network-node node-two">API</span>
      <span className="network-node node-three">CI/CD</span>
      <span className="network-node node-four">DATA</span>
      <span className="network-cross cross-one">+</span>
      <span className="network-cross cross-two">+</span>
    </div>
  );
}

function PipelineDemo() {
  const steps = [
    { number: '01', title: 'Source', sub: 'Application code' },
    { number: '02', title: 'Analyse', sub: 'Security checks' },
    { number: '03', title: 'Assess', sub: 'Risk prioritisation' },
    { number: '04', title: 'Report', sub: 'Demo summary' },
  ];

  const [activeStep, setActiveStep] = useState(0);

  return (
    <div className="pipeline-demo">
      <div className="demo-topline">
        <span><i className="live-dot" /> INTERACTIVE LAB</span>
        <span className="demo-label">SIMULATED</span>
      </div>

      <div className="demo-title">
        <div>
          <span className="muted-label">AI APPLICATION SECURITY</span>
          <h3>Security workflow</h3>
        </div>
        <span className="demo-symbol">⌘</span>
      </div>

      <div className="demo-pipeline">
        {steps.map((step, index) => (
          <button
            type="button"
            className={`demo-step ${activeStep === index ? 'is-active' : ''}`}
            key={step.number}
            onClick={() => setActiveStep(index)}
            aria-pressed={activeStep === index}
          >
            <span className="demo-step-number">{step.number}</span>
            <span className="demo-step-copy">
              <strong>{step.title}</strong>
              <small>{step.sub}</small>
            </span>
            <span className="demo-step-arrow">
              {activeStep === index ? '↗' : '＋'}
            </span>
          </button>
        ))}
      </div>

      <div className="demo-detail" aria-live="polite">
        <span className="muted-label">SELECTED STAGE</span>
        <h4>{steps[activeStep].title}</h4>
        <p>
          {[
            'Illustrative application source enters the workflow.',
            'Example security checks are represented without running real scanners.',
            'Synthetic findings demonstrate how risk review could be organised.',
            'A sample summary illustrates how results could be presented.',
          ][activeStep]}
        </p>
      </div>

      <div className="demo-footnote">
        <span>●</span> Fictional demo only · No live scans or private findings
      </div>
    </div>
  );
}

function ProjectCard({ project, expanded, onToggle }) {
  return (
    <article className={`project-card ${expanded ? 'project-expanded' : ''}`}>
      <div className={`project-visual ${project.visual}`}>
        <span className="project-visual-number">{project.number}</span>

        <img
          className="project-topic-image"
          src={project.image}
          alt={project.imageAlt}
          loading="lazy"
          decoding="async"
          referrerPolicy="no-referrer"
        />

        <span className="project-visual-corner">↗</span>
      </div>

      <div className="project-content">
        <div className="project-meta">
          <span>{project.category}</span>
          <span className="project-status">{project.status}</span>
        </div>

        <h3>{project.title}</h3>
        <p>{project.description}</p>

        <div className="project-tags">
          {project.tags.map((tag) => (
            <span key={tag}>{tag}</span>
          ))}
        </div>

        {expanded && (
          <div className="project-extra">
            <p>{project.details}</p>
            {project.link && (
              <a href={project.link} target="_blank" rel="noreferrer">
                Read publication ↗
              </a>
            )}
          </div>
        )}

        <button
          className="project-toggle"
          type="button"
          onClick={onToggle}
          aria-expanded={expanded}
        >
          {expanded ? 'Show less' : 'Explore project'}
          <span>{expanded ? '−' : '+'}</span>
        </button>
      </div>
    </article>
  );
}

function App() {
  const [activeFilter, setActiveFilter] = useState('ALL');
  const [expandedProject, setExpandedProject] = useState(null);

const filters = [
  'ALL',
  'RESEARCH',
  'AI SECURITY',
];

  const filteredProjects =
    activeFilter === 'ALL'
      ? projects
      : projects.filter((project) => project.category === activeFilter);

  return (
    <div className="portfolio">
      <nav className="navbar">
        <a className="logo" href="#home" aria-label="Jai Balaji home">
          <span className="logo-mark">J</span>
          <span>JAIBALAJI<span className="accent"> PORTFOLIO</span></span>
        </a>

        <div className="nav-links">
          <a href="#projects">Projects</a>
          <a href="#live-demo">Live Demo</a>
          <a href="#experience">Experience</a>
          <a href="#about">About</a>
        </div>

        <a className="nav-cta" href="#contact">
          Let's connect <span>↗</span>
        </a>
      </nav>

      <main id="home">
        <section className="hero">
          <div className="hero-copy">
            <div className="eyebrow">
              <span className="status-dot" />
              CYBERSECURITY ENGINEER · AI SECURITY
            </div>

            <h1>
              Building trust
              <br />
              into the <span className="gradient-text">digital</span>
              <br />
              world
            </h1>

            <p className="hero-description">
              I work across vulnerability management, security operations
              and DevSecOps — and I'm building toward AI application security.
            </p>

            <div className="hero-actions">
              <a className="button-primary" href="#projects">
                Explore my work <span>↘</span>
              </a>
              <a className="button-secondary" href="#experience">
                My journey
              </a>
            </div>

            <div className="hero-credentials">
              <span>CEH v10</span>
              <span className="credential-divider" />
              <span>MSc Cyber Security</span>
              <span className="credential-divider" />
              <span>NTU Singapore</span>
            </div>
          </div>

          <div className="hero-visual">
            <NetworkVisual />
            <div className="visual-caption">
              <span>SECURITY IN EVERY LAYER</span>
            </div>
          </div>

          <a className="scroll-cue" href="#projects">
            <span className="scroll-line" /> SCROLL TO EXPLORE
          </a>
        </section>

        <section className="impact-strip" aria-label="Career highlights">
          <div>
            <strong>70<span>+</span></strong>
            <span>Repositories in a Dependabot automation workflow</span>
          </div>
          <div>
            <strong>10</strong>
            <span>Business units supported by SecOps reporting</span>
          </div>
          <div>
            <strong>98<span>%</span></strong>
            <span>Reported acceleration of remediation process through automation</span>
          </div>
          <div>
            <strong>3<span>+</span></strong>
            <span>Years of cybersecurity experience stated in resume</span>
          </div>
        </section>

        <section id="projects" className="work-section section-wrap">
          <SectionHeading
            number="01"
            eyebrow="SELECTED WORK"
            title="Security, Made Practical"
          />

          <div className="work-intro">
            <p>
              From vulnerability intelligence to emerging AI security.
              Explore the projects and experience shaping my work.
            </p>

            <div className="filter-list" aria-label="Filter projects">
              {filters.map((filter) => (
                <button
                  type="button"
                  key={filter}
                  className={activeFilter === filter ? 'filter-active' : ''}
                  onClick={() => setActiveFilter(filter)}
                  aria-pressed={activeFilter === filter}
                >
                  {filter === 'SECURITY OPERATIONS' ? 'SECOPS' : filter}
                </button>
              ))}
            </div>
          </div>

          <div className="projects-grid">
            {filteredProjects.map((project) => (
              <ProjectCard
                key={project.id}
                project={project}
                expanded={expandedProject === project.id}
                onToggle={() =>
                  setExpandedProject(
                    expandedProject === project.id ? null : project.id
                  )
                }
              />
            ))}
          </div>
        </section>

        <section className="lab-section">
          <div className="section-wrap lab-layout">
            <div className="lab-copy">
              <span className="section-index">02 / FLAGSHIP PROJECT</span>
              <h2>
                Security for
                <br />
                the <span className="gradient-text">AI era</span>
              </h2>
              <p>
                An evolving AI DevSecOps learning project exploring how
                application security practices can be adapted for LLM
                applications — with AI agents as a future direction.
              </p>

              <div className="lab-capabilities">
                <span><i /> Prompt injection testing</span>
                <span><i /> Sensitive-data leakage checks</span>
                <span><i /> Security checks in CI/CD</span>
                <span><i /> Synthetic findings and reporting</span>
              </div>

              <span className="lab-disclaimer">
                LEARNING PROJECT · DEMONSTRATION DATA ONLY
              </span>
            </div>

            <PipelineDemo />
          </div>
        </section>

        <ProjectDocumentation />
        <div id="live-demo"><AssessmentPanel /></div>

        <section id="experience" className="experience-section section-wrap">
          <SectionHeading
            number="03"
            eyebrow="EXPERIENCE"
            title="Built through experience"
          />

          <div className="career-timeline">
            {career.map((item, index) => (
              <article className="career-item" key={item.company}>
                <div className="career-marker">
                  <span>{String(index + 1).padStart(2, '0')}</span>
                </div>

                <div className="career-date">{item.date}</div>

                <div className="career-details">
                  <div className="career-heading">
                    <div>
                      <h3>{item.company}</h3>
                      <p>{item.role}</p>
                    </div>
                    <span className="career-location">{item.location}</span>
                  </div>

                  <ul>
                    {item.points.map((point) => (
                      <li key={point}>{point}</li>
                    ))}
                  </ul>
                </div>
              </article>
            ))}
          </div>
        </section>

        <section id="about" className="about-section section-wrap">
          <div className="about-heading">
            <span className="section-index">04 / TOOLKIT</span>
            <h2>
              Curious by nature
              <br />
              <span className="gradient-text">Security by design</span>
            </h2>
          </div>

          <div className="about-content">
            <p>
              My work spans vulnerability assessment, risk-based remediation,
              SIEM monitoring and automation. I'm expanding that foundation
              into AI application security through practical projects.
            </p>

            <div className="skills-cloud">
              {skills.map((skill) => (
                <span key={skill}>{skill}</span>
              ))}
            </div>

            <div className="education-cards">
              <div>
                <span className="muted-label">2024 — 2026</span>
                <strong>MSc Cyber Security</strong>
                <span>Nanyang Technological University, Singapore</span>
              </div>
              <div>
                <span className="muted-label">2017 — 2021</span>
                <strong>BE Computer Science</strong>
                <span>Vellore Institute of Technology, India</span>
              </div>
            </div>
          </div>
        </section>

        <section id="contact" className="contact-section">
          <h2>Contact</h2>

          <div className="contact-links">
            <a href="tel:+919080443979" className="contact-link">
              <span>☎</span>
              <span>+91 90804 43979</span>
              <span>↗</span>
            </a>

            <a
              href="mailto:jaibalaji.0712@gmail.com"
              className="contact-link"
            >
              <span>✉</span>
              <span>jaibalaji.0712@gmail.com</span>
              <span>↗</span>
            </a>

            <a
              href="https://www.linkedin.com/in/jai-balaji/"
              target="_blank"
              rel="noreferrer"
              className="contact-link"
            >
              <span>in</span>
              <span>LinkedIn</span>
              <span>↗</span>
            </a>
          </div>
        </section>
      </main>

      <footer className="footer">
        <a className="logo" href="#home" aria-label="Jai Balaji home">
          <span className="logo-mark">J</span>
          <span>JAI<span className="accent"> BALAJI</span></span>
        </a>
        <span>CYBERSECURITY · DEVSECOPS · AI SECURITY</span>
        <a href="#home">Back to top ↑</a>
      </footer>
    </div>
  );
}

export default App;
