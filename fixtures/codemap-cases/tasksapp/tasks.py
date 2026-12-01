import pickle

from celery import Celery, shared_task

celery_app = Celery("t")


@shared_task
def restore(blob):  # MARK:task-shared
    return pickle.loads(blob)  # MARK:task-pickle


@celery_app.task(bind=True)
def cleanup(self, path):  # MARK:task-app
    import shutil

    shutil.rmtree(path)  # MARK:task-rmtree
