import { Component, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';
import { ApiService } from '../core/api.service';

@Component({
  selector: 'app-projects',
  standalone: true,
  imports: [FormsModule, CommonModule],
  template: `
    <div class="page">
      <h1>Projects</h1>
      <div class="card">
        <h3>Create project</h3>
        <input [(ngModel)]="newName" placeholder="Project name" />
        <input [(ngModel)]="newDescription" placeholder="Description" />
        <button (click)="createProject()">Create</button>
      </div>
      <ul class="list">
        <li *ngFor="let p of projects">
          <div class="row">
            <strong>{{ p.name }}</strong>
            <span class="muted">{{ p.id }}</span>
          </div>
          <div class="actions">
            <select [(ngModel)]="targetType[p.id]">
              <option value="URL">URL</option>
              <option value="API">API</option>
              <option value="DOMAIN">DOMAIN</option>
              <option value="IP">IP</option>
              <option value="CIDR">CIDR</option>
            </select>
            <input [(ngModel)]="targetValue[p.id]" placeholder="http://127.0.0.1:8080" />
            <button (click)="addTarget(p.id)">Add target</button>
            <button (click)="selectProject(p.id)">View findings</button>
          </div>
          <div *ngIf="selectedProjectId === p.id">
            <h4>Findings ({{ findings.length }})</h4>
            <ul>
              <li *ngFor="let f of findings">
                <span class="sev sev-{{ f.severity }}">{{ f.severity }}</span>
                {{ f.title }} <span class="muted">({{ f.status }})</span>
              </li>
            </ul>
          </div>
        </li>
      </ul>
    </div>
  `,
  styles: [`
    .page { padding: 1.5rem; }
    .card { border: 1px solid #ccd; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; display: flex; gap: .5rem; align-items: center; }
    input { padding: .4rem; border: 1px solid #ccd; border-radius: 6px; }
    button { padding: .4rem .7rem; background: #1f3864; color: #fff; border: none; border-radius: 6px; cursor: pointer; }
    .list { list-style: none; padding: 0; }
    .list li { border: 1px solid #ccd; border-radius: 8px; padding: 1rem; margin-bottom: .75rem; }
    .row { display: flex; justify-content: space-between; margin-bottom: .5rem; }
    .actions { display: flex; gap: .5rem; flex-wrap: wrap; }
    .muted { color: #777; font-size: .8rem; }
    .sev { font-weight: 700; font-size: .75rem; padding: .1rem .4rem; border-radius: 4px; margin-right: .4rem; }
    .sev-CRITICAL { color: #8b0000; } .sev-HIGH { color: #c0392b; } .sev-MEDIUM { color: #b7950b; }
    .sev-LOW { color: #1f618d; } .sev-INFO { color: #555; }
  `]
})
export class ProjectsComponent implements OnInit {
  projects: any[] = [];
  newName = '';
  newDescription = '';
  targetType: Record<string, string> = {};
  targetValue: Record<string, string> = {};
  selectedProjectId: string | null = null;
  findings: any[] = [];

  constructor(private api: ApiService) {}

  ngOnInit() {
    this.load();
  }

  load() {
    this.api.listProjects().subscribe({ next: (res) => this.projects = res });
  }

  createProject() {
    if (!this.newName.trim()) return;
    this.api.createProject(this.newName.trim(), this.newDescription).subscribe({
      next: () => { this.newName = ''; this.newDescription = ''; this.load(); }
    });
  }

  addTarget(projectId: string) {
    const type = this.targetType[projectId] || 'URL';
    const value = this.targetValue[projectId];
    if (!value) return;
    this.api.addTarget(projectId, type, value).subscribe({
      next: () => this.targetValue[projectId] = ''
    });
  }

  selectProject(projectId: string) {
    this.selectedProjectId = projectId;
    this.api.listFindings(projectId).subscribe({ next: (res) => this.findings = res });
  }
}
