import { Component, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';
import { ApiService } from '../core/api.service';

@Component({
  selector: 'app-agents',
  standalone: true,
  imports: [FormsModule, CommonModule],
  template: `
    <div class="page">
      <h1>AI Security Agents</h1>
      <p class="muted">Agents use only their declared tools. Active tools need an approved assessment.</p>
      <div class="card">
        <label>Project ID</label>
        <input [(ngModel)]="projectId" placeholder="project uuid" />
        <label>Agent</label>
        <select [(ngModel)]="agentName">
          <option *ngFor="let a of agents" [value]="a.name">{{ a.name }}</option>
        </select>
        <label>Assessment ID (optional)</label>
        <input [(ngModel)]="assessmentId" placeholder="assessment uuid" />
        <label>Instruction (optional)</label>
        <textarea [(ngModel)]="instruction" rows="2"></textarea>
        <button (click)="run()" [disabled]="running || !projectId">Run agent</button>
      </div>
      <div *ngIf="result" class="card">
        <h3>Run {{ result.agent }}</h3>
        <div class="muted">LLM used: {{ result.llmUsed }} | Tools: {{ result.toolsUsed?.join(', ') }}</div>
        <pre>{{ result.output }}</pre>
        <div *ngIf="result.notes?.length">
          <p *ngFor="let n of result.notes" class="note">{{ n }}</p>
        </div>
      </div>
      <h2>Agent runs</h2>
      <ul class="list" *ngIf="projectId">
        <li *ngFor="let r of runs">
          <strong>{{ r.agent }}</strong> - {{ r.status }} <span class="muted">{{ r.createdAt }}</span>
          <div class="muted">Tools: {{ r.toolsUsed?.join(', ') }} | LLM: {{ r.llmUsed }}</div>
        </li>
      </ul>
    </div>
  `,
  styles: [`
    .page { padding: 1.5rem; }
    .card { border: 1px solid #ccd; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; display: flex; flex-direction: column; gap: .5rem; }
    input, select, textarea { padding: .4rem; border: 1px solid #ccd; border-radius: 6px; }
    button { padding: .5rem .8rem; background: #1f3864; color: #fff; border: none; border-radius: 6px; cursor: pointer; width: fit-content; }
    button:disabled { opacity: .6; cursor: default; }
    pre { white-space: pre-wrap; background: #f6f8fa; padding: 1rem; border-radius: 6px; }
    .muted { color: #777; font-size: .85rem; }
    .note { color: #8a6d00; font-size: .85rem; }
    .list { list-style: none; padding: 0; }
    .list li { border: 1px solid #ccd; border-radius: 8px; padding: .75rem; margin-bottom: .5rem; }
  `]
})
export class AgentsComponent implements OnInit {
  agents: any[] = [];
  projectId = '';
  agentName = 'VULNERABILITY_TRIAGE';
  assessmentId = '';
  instruction = '';
  running = false;
  result: any = null;
  runs: any[] = [];

  constructor(private api: ApiService) {}

  ngOnInit() {
    this.api.listAgents().subscribe({ next: (res) => this.agents = res });
  }

  run() {
    this.running = true;
    this.result = null;
    this.api.runAgent(this.projectId, this.agentName,
      this.assessmentId || null, this.instruction).subscribe({
      next: (res) => { this.result = res; this.running = false; this.loadRuns(); },
      error: (err) => { this.result = { agent: this.agentName, output: err?.error?.error ?? 'Run failed', llmUsed: false, toolsUsed: [] }; this.running = false; }
    });
  }

  loadRuns() {
    if (!this.projectId) return;
    this.api.listAgentRuns(this.projectId).subscribe({ next: (res) => this.runs = res });
  }
}
