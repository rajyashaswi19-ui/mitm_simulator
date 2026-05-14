import sys
from PyQt5.QtWidgets import QApplication
from gui.main_window import MainWindow
from core.logger import setup_logger

setup_logger()

app = QApplication(sys.argv)
app.setStyle('Fusion')
window = MainWindow()
window.show()
sys.exit(app.exec_())
