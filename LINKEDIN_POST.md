# LinkedIn submission

The project is ready. These last steps need your own GitHub and LinkedIn
accounts, so they cannot be completed for you.

## 1. Push the project to GitHub

A local Git repository is already initialized and committed on the `main`
branch. Create an **empty** repository named `logsentry` on GitHub (do not
add a README, .gitignore, or license), then run from this folder:

```bash
git remote add origin https://github.com/YOUR-USERNAME/logsentry.git
git push -u origin main
```

## 2. Capture 2-3 screenshots or a 30-60 second demo

Good screenshot set:

1. The project folder / `logsentry.py` open in an editor.
2. A terminal running `python logsentry.py`, showing parsed `[OK]` and
   `[SKIP]` lines.
3. The summary at the bottom, especially the suspicious IPs section.

To make the demo repeatable, run:

```bash
python logsentry.py
python logsentry.py --quiet
```

The saved run in `demo_output.txt` can also be opened for a quick capture.

## 3. Post on LinkedIn

Suggested caption (from the task):

> 🚀 Week 1 of my remote cybersecurity internship at @SkillMe is done! Here's my milestone for 'LogSentry: Brute-force Login Detector'.
>
> What I did in Week 1:
> * Built a Python parser that extracts fields from authentication logs
> * Used regular expressions to turn raw log lines into structured data
> * Learned how defenders use logs to spot problems
>
> Here's a quick demo of it running 👇
>
> We're hiring tech interns. Apply for the remote cybersecurity internship at SkillMe: https://www.skill-me-intern.in/internships/cybersecurity?utm_source=linkedin&utm_medium=student_post&utm_campaign=week1&utm_content=cyber
>
> #SkillMe #CybersecurityInternship #Internship #CyberSecurity #BuildInPublic #LearningByDoing #TechInternship

Put the GitHub repository link in the post or in the first comment. Tag
`@SkillMe`.

## 4. Submit the post link

On your LinkedIn post, click `...` → **Copy link to post**, then paste that
URL into the internship dashboard and submit it for review.
